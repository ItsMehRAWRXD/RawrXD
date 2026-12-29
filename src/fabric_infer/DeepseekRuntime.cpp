#include "DeepseekRuntime.hpp"

#include "QuantKernels.hpp"
#include "fabric_space.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <numeric>
#include <sstream>

namespace fabric_infer {
namespace {

using Clock = std::chrono::steady_clock;

constexpr uint64_t kGranule = 64 * 1024;

class Lease {
public:
    Lease(uint64_t logical, uint64_t bytes, uint64_t window, RuntimeStats& st) : st_(st) {
        if (bytes + (logical & (kGranule - 1)) > window) return;
        const auto t0 = Clock::now();
        ptr_ = static_cast<const uint8_t*>(FabricSpaceAcquire(logical, bytes, &lease_));
        const auto t1 = Clock::now();
        st_.leaseSeconds += std::chrono::duration<double>(t1 - t0).count();
        if (ptr_) {
            ++st_.leases;
            st_.weightBytes += bytes;
            st_.peakPinnedBytes = (std::max)(st_.peakPinnedBytes, bytes);
            // Fault pages in on the calling thread so only one storage read
            // is outstanding while workers compute from resident pages.
            const volatile uint8_t* p = ptr_;
            uint8_t sink = 0;
            for (uint64_t i = 0; i < bytes; i += 4096) sink ^= p[i];
            sink ^= p[bytes - 1];
            (void)sink;
            st_.faultSeconds += std::chrono::duration<double>(Clock::now() - t1).count();
        }
    }
    ~Lease() { if (ptr_) FabricSpaceRelease(lease_.id, lease_.generation); }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    const uint8_t* get() const { return ptr_; }
private:
    RuntimeStats& st_;
    FabricSpaceLease lease_{};
    const uint8_t* ptr_ = nullptr;
};

float silu(float x) { return x / (1.0f + std::exp(-x)); }

}  // namespace

ThreadPool::ThreadPool(unsigned threads) {
    if (!threads) threads = (std::max)(1u, std::thread::hardware_concurrency());
    for (unsigned i = 1; i < threads; ++i) threads_.emplace_back([this] { worker(); });
}
ThreadPool::~ThreadPool() {
    { std::lock_guard<std::mutex> l(mu_); stop_ = true; }
    cv_.notify_all();
    for (auto& t : threads_) t.join();
}
void ThreadPool::drain() {
    for (;;) {
        const size_t b = next_.fetch_add(chunk_);
        if (b >= count_) return;
        (*fn_)(b, (std::min)(count_, b + chunk_));
    }
}
void ThreadPool::worker() {
    uint64_t seen = 0;
    for (;;) {
        std::unique_lock<std::mutex> l(mu_);
        cv_.wait(l, [&] { return stop_ || gen_ != seen; });
        if (stop_) return;
        seen = gen_;
        l.unlock();
        drain();
        l.lock();
        if (--active_ == 0) done_.notify_one();
    }
}
void ThreadPool::run(size_t count, const std::function<void(size_t, size_t)>& fn) {
    if (!count) return;
    if (threads_.empty() || count == 1) { fn(0, count); return; }
    {
        std::lock_guard<std::mutex> l(mu_);
        fn_ = &fn;
        count_ = count;
        chunk_ = (std::max<size_t>)(1, count / ((threads_.size() + 1) * 4));
        next_ = 0;
        active_ = unsigned(threads_.size());
        ++gen_;
    }
    cv_.notify_all();
    drain();
    std::unique_lock<std::mutex> l(mu_);
    done_.wait(l, [&] { return active_ == 0; });
}

DeepseekRuntime::~DeepseekRuntime() = default;

const Tensor* DeepseekRuntime::need(const std::string& name, std::initializer_list<uint64_t> dims) {
    const Tensor* t = model_.find(name);
    if (!t) { if (err_.empty()) err_ = "missing tensor " + name; return nullptr; }
    size_t i = 0;
    for (uint64_t d : dims) {
        if (t->dims[i++] != d) { if (err_.empty()) err_ = "unexpected shape for " + name; return nullptr; }
    }
    for (; i < 4; ++i)
        if (t->dims[i] != 1) { if (err_.empty()) err_ = "unexpected rank for " + name; return nullptr; }
    return t;
}

bool DeepseekRuntime::load(const std::string& path, const RuntimeOptions& opt, std::string& error) {
    opt_ = opt;
    if (!model_.open(path, error)) return false;
    if (model_.str("general.architecture") != "deepseek2") { error = "architecture is not deepseek2"; return false; }
    if (!tok_.load(model_, error)) return false;
    auto u = [&](const char* k, double d = 0) { return uint32_t(model_.num(std::string("deepseek2.") + k, d)); };
    auto f = [&](const char* k, double d = 0) { return float(model_.num(std::string("deepseek2.") + k, d)); };
    nLayer_ = u("block_count");
    nEmbd_ = u("embedding_length");
    nHead_ = u("attention.head_count");
    nFf_ = u("feed_forward_length");
    nFfExp_ = u("expert_feed_forward_length");
    nExpert_ = u("expert_count");
    nUsed_ = u("expert_used_count");
    nDense_ = u("leading_dense_block_count");
    nShared_ = u("expert_shared_count");
    qLora_ = u("attention.q_lora_rank");
    kvLora_ = u("attention.kv_lora_rank");
    rot_ = u("rope.dimension_count");
    const uint32_t kLen = u("attention.key_length_mla", u("attention.key_length"));
    vDim_ = u("attention.value_length_mla", u("attention.value_length"));
    vocab_ = u("vocab_size", double(tok_.vocabSize()));
    eps_ = f("attention.layer_norm_rms_epsilon");
    routeScale_ = f("expert_weights_scale", 1);
    routeNorm_ = u("expert_weights_norm") != 0;
    if (!nLayer_ || !nEmbd_ || !nHead_ || !qLora_ || !kvLora_ || !rot_ || kLen <= rot_ || !vDim_ ||
        vocab_ != tok_.vocabSize() || u("expert_gating_func") != 2) {
        error = "unsupported deepseek2 configuration";
        return false;
    }
    nope_ = kLen - rot_;

    nGroup_ = u("expert_group_count", 1);
    nGroupUsed_ = u("expert_group_used_count", 1);
    if (opt.groupRouting < 0 && !model_.has("deepseek2.expert_group_count") && nExpert_ == 256 && nLayer_ == 61) {
        // DeepSeek-V3/R1 config.json: n_group = 8, topk_group = 4.
        nGroup_ = 8;
        nGroupUsed_ = 4;
    }

    // YaRN rotary embedding.
    const float base = f("rope.freq_base", 10000);
    const float factor = f("rope.scaling.factor", 1);
    const bool yarn = model_.str("deepseek2.rope.scaling.type") == "yarn";
    const float orig = f("rope.scaling.original_context_length", 4096);
    const float logMul = f("rope.scaling.yarn_log_multiplier", 0) / 0.1f;
    const float pi2 = 6.283185307179586f;
    auto corr = [&](float beta) { return rot_ * std::log(orig / (beta * pi2)) / (2 * std::log(base)); };
    const float lo = (std::max)(0.0f, std::floor(corr(32.0f)));
    const float hi = (std::min)(float(rot_ - 1), std::ceil(corr(1.0f)));
    ropeFreq_.resize(rot_ / 2);
    for (uint32_t i = 0; i < rot_ / 2; ++i) {
        const float extra = std::pow(base, -2.0f * i / rot_);
        if (!yarn) { ropeFreq_[i] = extra / factor; continue; }
        const float ramp = (std::min)(1.0f, (std::max)(0.0f, (float(i) - lo) / (std::max)(0.001f, hi - lo)));
        const float mix = 1.0f - ramp;
        ropeFreq_[i] = (extra / factor) * (1 - mix) + extra * mix;
    }
    float mscale = 1.0f;
    if (yarn && factor > 1.0f) {
        const float m = 0.1f * logMul * std::log(factor) + 1.0f;
        mscale = logMul != 0 ? m : 1.0f + 0.1f * std::log(factor);
        if (logMul == 0) ropeMul_ = mscale;
    }
    kqScale_ = mscale * mscale / std::sqrt(float(kLen));

    embd_ = need("token_embd.weight", {nEmbd_, vocab_});
    outNorm_ = need("output_norm.weight", {nEmbd_});
    output_ = model_.find("output.weight") ? need("output.weight", {nEmbd_, vocab_}) : embd_;
    layers_.assign(nLayer_, Layer{});
    for (uint32_t i = 0; i < nLayer_; ++i) {
        Layer& L = layers_[i];
        const std::string p = "blk." + std::to_string(i) + ".";
        auto W = [&](const char* n, std::initializer_list<uint64_t> d) { return need(p + n + ".weight", d); };
        L.attnNorm = W("attn_norm", {nEmbd_});
        L.qa = W("attn_q_a", {nEmbd_, qLora_});
        L.qaNorm = W("attn_q_a_norm", {qLora_});
        L.qb = W("attn_q_b", {qLora_, uint64_t(nHead_) * kLen});
        L.kva = W("attn_kv_a_mqa", {nEmbd_, kvLora_ + rot_});
        L.kvaNorm = W("attn_kv_a_norm", {kvLora_});
        if (model_.find(p + "attn_k_b.weight")) {
            L.kb = W("attn_k_b", {nope_, kvLora_, nHead_});
            L.vb = W("attn_v_b", {kvLora_, vDim_, nHead_});
        } else {
            L.kvb = W("attn_kv_b", {kvLora_, uint64_t(nHead_) * (nope_ + vDim_)});
        }
        L.wo = W("attn_output", {uint64_t(nHead_) * vDim_, nEmbd_});
        L.ffnNorm = W("ffn_norm", {nEmbd_});
        if (i < nDense_) {
            L.gate = W("ffn_gate", {nEmbd_, nFf_});
            L.up = W("ffn_up", {nEmbd_, nFf_});
            L.down = W("ffn_down", {nFf_, nEmbd_});
        } else {
            L.router = W("ffn_gate_inp", {nEmbd_, nExpert_});
            L.bias = need(p + "exp_probs_b.bias", {nExpert_});
            L.gateExps = W("ffn_gate_exps", {nEmbd_, nFfExp_, nExpert_});
            L.upExps = W("ffn_up_exps", {nEmbd_, nFfExp_, nExpert_});
            L.downExps = W("ffn_down_exps", {nFfExp_, nEmbd_, nExpert_});
            const uint64_t sh = uint64_t(nFfExp_) * nShared_;
            L.gateSh = W("ffn_gate_shexp", {nEmbd_, sh});
            L.upSh = W("ffn_up_shexp", {nEmbd_, sh});
            L.downSh = W("ffn_down_shexp", {sh, nEmbd_});
        }
    }
    if (!err_.empty()) { error = err_; return false; }

    FabricSpaceStatsBlock sb{};
    FabricSpaceStats(&sb);
    opt_.windowBytes = (std::min)(opt.windowBytes, sb.view_budget);
    if (opt_.windowBytes <= 2 * kGranule) { error = "mapping window too small"; return false; }
    chunkBytes_ = opt_.windowBytes - kGranule;
    kv_.assign(nLayer_, {});
    pool_ = std::make_unique<ThreadPool>(opt.threads);
    return true;
}

std::string DeepseekRuntime::describe() const {
    std::ostringstream o;
    o << model_.str("general.name") << ": layers=" << nLayer_ << " hidden=" << nEmbd_ << " heads=" << nHead_
      << " q_lora=" << qLora_ << " kv_lora=" << kvLora_ << " nope=" << nope_ << " rope=" << rot_ << " v=" << vDim_
      << " dense=" << nDense_ << " ff=" << nFf_ << " experts=" << nExpert_ << " top" << nUsed_
      << " shared=" << nShared_ << " ff_exp=" << nFfExp_ << " groups=" << nGroupUsed_ << "/" << nGroup_
      << " route_scale=" << routeScale_ << " kq_scale=" << kqScale_ << " eps=" << eps_ << " vocab=" << vocab_
      << " tokenizer=" << tok_.pre() << " bos=" << tok_.bos() << " eos=" << tok_.eos();
    return o.str();
}

uint64_t DeepseekRuntime::kvBytes() const {
    uint64_t n = 0;
    for (const auto& k : kv_) n += k.size() * sizeof(float);
    return n;
}

void DeepseekRuntime::trace(const std::string& name, const void* data, size_t bytes) {
    if (opt_.traceDir.empty()) return;
    FILE* fp = std::fopen((opt_.traceDir + "/" + name + ".bin").c_str(), "wb");
    if (fp) { std::fwrite(data, 1, bytes, fp); std::fclose(fp); }
}

bool DeepseekRuntime::matmulGather(const Tensor& t, uint64_t row0, uint64_t rows, const std::vector<const float*>& xs,
                                   const std::vector<float*>& ys) {
    const size_t cols = size_t(t.dims[0]);
    const size_t rb = rowBytes(t.type, cols);
    const uint64_t per = (std::max<uint64_t>)(1, chunkBytes_ / rb);
    for (uint64_t r = 0; r < rows; r += per) {
        const uint64_t n = (std::min)(per, rows - r);
        Lease lease(t.logical + (row0 + r) * rb, n * rb, opt_.windowBytes, stats_);
        if (!lease.get()) { err_ = "FabricSpaceAcquire failed for " + t.name; return false; }
        const uint8_t* base = lease.get();
        pool_->run(size_t(n), [&](size_t b, size_t e) {
            thread_local std::vector<float> dec;
            if (xs.size() > 1 && dec.size() < cols) dec.resize(cols);
            for (size_t i = b; i < e; ++i) {
                const uint8_t* row = base + i * rb;
                if (xs.size() == 1) { ys[0][r + i] = dotRow(t.type, row, xs[0], cols); continue; }
                dequantize(t.type, row, dec.data(), cols);
                for (size_t k = 0; k < xs.size(); ++k)
                    ys[k][r + i] = dotRow(0, reinterpret_cast<const uint8_t*>(dec.data()), xs[k], cols);
            }
        });
    }
    return true;
}

bool DeepseekRuntime::matmul(const Tensor& t, uint64_t row0, uint64_t rows, const float* x, size_t nTok, float* y) {
    std::vector<const float*> xs(nTok);
    std::vector<float*> ys(nTok);
    for (size_t i = 0; i < nTok; ++i) { xs[i] = x + i * t.dims[0]; ys[i] = y + i * rows; }
    return matmulGather(t, row0, rows, xs, ys);
}

bool DeepseekRuntime::vectorF32(const Tensor& t, std::vector<float>& out) {
    Lease lease(t.logical, t.bytes, opt_.windowBytes, stats_);
    if (!lease.get()) { err_ = "FabricSpaceAcquire failed for " + t.name; return false; }
    out.resize(size_t(t.elements()));
    dequantize(t.type, lease.get(), out.data(), out.size());
    return true;
}

bool DeepseekRuntime::norm(const Tensor& w, const float* x, float* y, size_t n, size_t nTok) {
    std::vector<float> g;
    if (!vectorF32(w, g)) return false;
    for (size_t t = 0; t < nTok; ++t) {
        const float* xi = x + t * n;
        double ss = 0;
        for (size_t i = 0; i < n; ++i) ss += double(xi[i]) * xi[i];
        const float inv = float(1.0 / std::sqrt(ss / double(n) + eps_));
        for (size_t i = 0; i < n; ++i) y[t * n + i] = xi[i] * inv * g[i];
    }
    return true;
}

void DeepseekRuntime::rope(float* v, uint32_t pos) const {
    for (uint32_t i = 0; i < rot_ / 2; ++i) {
        const float a = float(pos) * ropeFreq_[i];
        const float c = std::cos(a) * ropeMul_, s = std::sin(a) * ropeMul_;
        const float x0 = v[2 * i], x1 = v[2 * i + 1];
        v[2 * i] = x0 * c - x1 * s;
        v[2 * i + 1] = x0 * s + x1 * c;
    }
}

bool DeepseekRuntime::attention(uint32_t il, const float* x, size_t nTok, float* out) {
    const Layer& L = layers_[il];
    const size_t kLen = nope_ + rot_, lat = kvLora_ + rot_;
    std::vector<float> qa(nTok * qLora_), q(nTok * nHead_ * kLen), kv(nTok * lat);
    if (!matmul(*L.qa, 0, qLora_, x, nTok, qa.data()) || !norm(*L.qaNorm, qa.data(), qa.data(), qLora_, nTok) ||
        !matmul(*L.qb, 0, nHead_ * kLen, qa.data(), nTok, q.data()) ||
        !matmul(*L.kva, 0, lat, x, nTok, kv.data()))
        return false;

    std::vector<float> kvn(nTok * kvLora_);
    for (size_t t = 0; t < nTok; ++t) std::memcpy(&kvn[t * kvLora_], &kv[t * lat], kvLora_ * 4);
    if (!norm(*L.kvaNorm, kvn.data(), kvn.data(), kvLora_, nTok)) return false;
    auto& cache = kv_[il];
    cache.resize((pos_ + nTok) * lat);
    for (size_t t = 0; t < nTok; ++t) {
        float* c = &cache[(pos_ + t) * lat];
        std::memcpy(c, &kvn[t * kvLora_], kvLora_ * 4);
        std::memcpy(c + kvLora_, &kv[t * lat + kvLora_], rot_ * 4);
        rope(c + kvLora_, uint32_t(pos_ + t));
        for (uint32_t h = 0; h < nHead_; ++h) rope(&q[(t * nHead_ + h) * kLen + nope_], uint32_t(pos_ + t));
    }

    const Tensor& kt = L.kb ? *L.kb : *L.kvb;
    const Tensor& vt = L.vb ? *L.vb : *L.kvb;
    const size_t kRow = rowBytes(kt.type, size_t(kt.dims[0]));
    const size_t vRow = rowBytes(vt.type, kvLora_);
    auto kl = std::make_unique<Lease>(kt.logical, kt.bytes, opt_.windowBytes, stats_);
    if (!kl->get()) { err_ = "FabricSpaceAcquire failed for " + kt.name; return false; }
    std::unique_ptr<Lease> vl;
    const uint8_t* kBase = kl->get();
    const uint8_t* vBase = kBase;
    if (L.vb) {
        vl = std::make_unique<Lease>(vt.logical, vt.bytes, opt_.windowBytes, stats_);
        if (!vl->get()) { err_ = "FabricSpaceAcquire failed for " + vt.name; return false; }
        vBase = vl->get();
    }
    std::vector<float> heads(nTok * nHead_ * vDim_);
    pool_->run(nHead_, [&](size_t b, size_t e) {
        std::vector<float> qAbs(kvLora_), acc(kvLora_), scores(pos_ + nTok);
        for (size_t h = b; h < e; ++h) {
            for (size_t t = 0; t < nTok; ++t) {
                const float* qh = &q[(t * nHead_ + h) * kLen];
                if (L.kb) {
                    const uint8_t* kb = kBase + h * kvLora_ * kRow;
                    for (uint32_t c = 0; c < kvLora_; ++c) qAbs[c] = dotRow(kt.type, kb + c * kRow, qh, nope_);
                } else {
                    std::fill(qAbs.begin(), qAbs.end(), 0.0f);
                    const uint8_t* kb = kBase + h * (nope_ + vDim_) * kRow;
                    for (uint32_t i = 0; i < nope_; ++i) axpyRow(kt.type, kb + i * kRow, qh[i], qAbs.data(), kvLora_);
                }
                const size_t n = pos_ + t + 1;
                float mx = -INFINITY;
                for (size_t s = 0; s < n; ++s) {
                    const float* c = &cache[s * lat];
                    const float d = dotRow(0, reinterpret_cast<const uint8_t*>(c), qAbs.data(), kvLora_) +
                                    dotRow(0, reinterpret_cast<const uint8_t*>(c + kvLora_), qh + nope_, rot_);
                    scores[s] = d * kqScale_;
                    mx = (std::max)(mx, scores[s]);
                }
                double sum = 0;
                for (size_t s = 0; s < n; ++s) { scores[s] = std::exp(scores[s] - mx); sum += scores[s]; }
                std::fill(acc.begin(), acc.end(), 0.0f);
                for (size_t s = 0; s < n; ++s) {
                    const float a = float(scores[s] / sum);
                    const float* c = &cache[s * lat];
                    for (uint32_t i = 0; i < kvLora_; ++i) acc[i] += a * c[i];
                }
                const uint8_t* vb = L.vb ? vBase + h * vDim_ * vRow : vBase + (h * (nope_ + vDim_) + nope_) * vRow;
                float* o = &heads[(t * nHead_ + h) * vDim_];
                for (uint32_t i = 0; i < vDim_; ++i) o[i] = dotRow(vt.type, vb + i * vRow, acc.data(), kvLora_);
            }
        }
    });
    vl.reset();
    kl.reset();
    return matmul(*L.wo, 0, nEmbd_, heads.data(), nTok, out);
}

bool DeepseekRuntime::swiglu(const Tensor& g, const Tensor& u, const Tensor& d, uint64_t expert, uint64_t inter,
                             const std::vector<const float*>& xs, std::vector<float>& out) {
    const size_t n = xs.size();
    std::vector<float> a(n * inter), b(n * inter);
    std::vector<float*> ya(n), yb(n);
    for (size_t i = 0; i < n; ++i) { ya[i] = &a[i * inter]; yb[i] = &b[i * inter]; }
    if (!matmulGather(g, expert * inter, inter, xs, ya) || !matmulGather(u, expert * inter, inter, xs, yb))
        return false;
    for (size_t i = 0; i < a.size(); ++i) a[i] = silu(a[i]) * b[i];
    out.resize(n * nEmbd_);
    return matmul(d, expert * nEmbd_, nEmbd_, a.data(), n, out.data());
}

bool DeepseekRuntime::ffn(uint32_t il, const float* x, size_t nTok, float* out) {
    const Layer& L = layers_[il];
    std::vector<const float*> xs(nTok);
    for (size_t t = 0; t < nTok; ++t) xs[t] = x + t * nEmbd_;
    std::vector<float> tmp;
    if (il < nDense_) {
        if (!swiglu(*L.gate, *L.up, *L.down, 0, nFf_, xs, tmp)) return false;
        std::memcpy(out, tmp.data(), tmp.size() * 4);
        return true;
    }
    std::vector<float> probs(nTok * nExpert_), bias;
    if (!matmul(*L.router, 0, nExpert_, x, nTok, probs.data()) || !vectorF32(*L.bias, bias)) return false;
    for (float& p : probs) p = 1.0f / (1.0f + std::exp(-p));

    struct Use { uint32_t tok; float w; };
    std::vector<std::vector<Use>> uses(nExpert_);
    for (size_t t = 0; t < nTok; ++t) {
        const float* p = &probs[t * nExpert_];
        std::vector<float> sel(nExpert_);
        for (uint32_t e = 0; e < nExpert_; ++e) sel[e] = p[e] + bias[e];
        if (nGroup_ > 1) {
            const uint32_t per = nExpert_ / nGroup_;
            std::vector<std::pair<float, uint32_t>> gs;
            for (uint32_t g = 0; g < nGroup_; ++g) {
                std::vector<float> v(sel.begin() + g * per, sel.begin() + (g + 1) * per);
                std::partial_sort(v.begin(), v.begin() + 2, v.end(), std::greater<float>());
                gs.emplace_back(v[0] + v[1], g);
            }
            std::sort(gs.begin(), gs.end(), [](auto& l, auto& r) { return l.first > r.first; });
            for (uint32_t g = nGroupUsed_; g < nGroup_; ++g)
                std::fill_n(sel.begin() + gs[g].second * per, per, -INFINITY);
        }
        std::vector<int32_t> idx(nExpert_);
        std::iota(idx.begin(), idx.end(), 0);
        std::partial_sort(idx.begin(), idx.begin() + nUsed_, idx.end(), [&](int32_t l, int32_t r) { return sel[l] > sel[r]; });
        std::vector<float> w(nUsed_);
        float sum = 0;
        for (uint32_t k = 0; k < nUsed_; ++k) { w[k] = p[idx[k]]; sum += w[k]; }
        for (uint32_t k = 0; k < nUsed_; ++k) {
            if (routeNorm_) w[k] /= (std::max)(sum, 6.103515625e-5f);
            w[k] *= routeScale_;
            uses[idx[k]].push_back({uint32_t(t), w[k]});
        }
        if (t + 1 == nTok) {
            trace("ffn_moe_topk-" + std::to_string(il), idx.data(), nUsed_ * 4);
            trace("ffn_moe_weights_scaled-" + std::to_string(il), w.data(), nUsed_ * 4);
        }
    }
    std::fill(out, out + nTok * nEmbd_, 0.0f);
    for (uint32_t e = 0; e < nExpert_; ++e) {
        if (uses[e].empty()) continue;
        std::vector<const float*> ex;
        for (const Use& us : uses[e]) ex.push_back(xs[us.tok]);
        if (!swiglu(*L.gateExps, *L.upExps, *L.downExps, e, nFfExp_, ex, tmp)) return false;
        for (size_t k = 0; k < ex.size(); ++k) {
            float* o = out + size_t(uses[e][k].tok) * nEmbd_;
            for (uint32_t i = 0; i < nEmbd_; ++i) o[i] += uses[e][k].w * tmp[k * nEmbd_ + i];
        }
    }
    if (!swiglu(*L.gateSh, *L.upSh, *L.downSh, 0, uint64_t(nFfExp_) * nShared_, xs, tmp)) return false;
    for (size_t i = 0; i < tmp.size(); ++i) out[i] += tmp[i];
    return true;
}

bool DeepseekRuntime::forward(const std::vector<int32_t>& tokens, std::vector<float>& logits, std::string& error) {
    const size_t nTok = tokens.size();
    if (!nTok || pos_ + nTok > opt_.maxContext) { error = "context capacity exceeded"; return false; }
    std::vector<float> h(nTok * nEmbd_), n(nTok * nEmbd_), o(nTok * nEmbd_);
    const size_t rb = rowBytes(embd_->type, nEmbd_);
    for (size_t t = 0; t < nTok; ++t) {
        if (tokens[t] < 0 || uint32_t(tokens[t]) >= vocab_) { error = "token out of range"; return false; }
        Lease l(embd_->logical + uint64_t(tokens[t]) * rb, rb, opt_.windowBytes, stats_);
        if (!l.get()) { error = "embedding lease failed"; return false; }
        dequantize(embd_->type, l.get(), &h[t * nEmbd_], nEmbd_);
    }
    const uint32_t last = opt_.layerLimit ? (std::min)(opt_.layerLimit, nLayer_) : nLayer_;
    for (uint32_t il = 0; il < last; ++il) {
        const Layer& L = layers_[il];
        if (!norm(*L.attnNorm, h.data(), n.data(), nEmbd_, nTok) || !attention(il, n.data(), nTok, o.data())) {
            error = err_; return false;
        }
        for (size_t i = 0; i < h.size(); ++i) h[i] += o[i];
        trace("ffn_inp-" + std::to_string(il), &h[(nTok - 1) * nEmbd_], nEmbd_ * 4);
        if (!norm(*L.ffnNorm, h.data(), n.data(), nEmbd_, nTok) || !ffn(il, n.data(), nTok, o.data())) {
            error = err_; return false;
        }
        for (size_t i = 0; i < h.size(); ++i) h[i] += o[i];
        for (float v : h) if (!std::isfinite(v)) { error = "non-finite activation in layer " + std::to_string(il); return false; }
        trace("l_out-" + std::to_string(il), &h[(nTok - 1) * nEmbd_], nEmbd_ * 4);
        if (!opt_.traceDir.empty()) { std::fprintf(stderr, "layer %u\n", il); std::fflush(stderr); }
    }
    if (last < nLayer_) {
        logits.clear();
        opt_.traceDir.clear();
        pos_ += uint32_t(nTok);
        return true;
    }
    if (!norm(*outNorm_, &h[(nTok - 1) * nEmbd_], n.data(), nEmbd_, 1)) { error = err_; return false; }
    trace("result_norm", n.data(), nEmbd_ * 4);
    logits.resize(vocab_);
    if (!matmul(*output_, 0, vocab_, n.data(), 1, logits.data())) { error = err_; return false; }
    opt_.traceDir.clear();
    pos_ += uint32_t(nTok);
    return true;
}

}  // namespace fabric_infer
