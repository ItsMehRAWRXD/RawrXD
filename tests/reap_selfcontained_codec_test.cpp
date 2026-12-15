// Tests for the self-contained reconstructive block codec.
// Verifies byte-exact reconstruction (RAW/ZERO/CONSTANT/REPEAT/DICTIONARY),
// container round-trip, and self-contained decode with no source backing.
#include "deep2/ReapSelfContainedCodec.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <random>
#include <filesystem>
#include <fstream>
#include <type_traits>
#include <thread>
#include <array>

using namespace Deep2::ReapSelf;

static int g_fail = 0;
static void Chk(bool c, const char* n) { if (!c) { std::printf("FAIL: %s\n", n); ++g_fail; } else std::printf("PASS: %s\n", n); }

int main() {
    {
        PackageReader unopened;
        std::vector<PackageReader::DeviceSpan> spans;
        std::string error;
        Chk(!unopened.readLogicalRange(0,0,nullptr,error),"unopened host range rejected");
        Chk(!unopened.decodeRangeToDevice(0,0,spans),"unopened device range rejected");
        Chk(!unopened.decodeRangeToDevice(UINT64_MAX,2,spans)&&spans.empty(),"invalid range returns no device leases");
        spans.push_back({101, 0, 1});
        Chk(!unopened.decodeRangeToDevice(0,0,spans) &&
            spans.size()==1 && spans[0].lease==101,
            "invalid device range cannot discard caller-owned lease");
        spans.clear();
        Chk(unopened.prefetchRange(UINT64_MAX,2)==0,"invalid prefetch range returns no blocks");
    }
    // RLE and LZ are streaming readers: aliasing their encoded input with the
    // output must fail without mutating either buffer or losing valid decoding.
    {
        std::array<uint8_t,8> encodedRle{{0x80,0xAB,0,0,0,0,0,0}};
        const auto beforeRle=encodedRle;
        std::array<uint8_t,3> decodedRle{};
        Chk(DecodeRle(encodedRle.data(),2,decodedRle.data(),3) &&
            decodedRle[0]==0xAB && decodedRle[1]==0xAB && decodedRle[2]==0xAB,
            "RLE independent output roundtrip");
        Chk(!DecodeRle(encodedRle.data(),2,encodedRle.data(),3) &&
            encodedRle==beforeRle,"RLE exact input/output alias rejected");
        Chk(!DecodeRle(encodedRle.data(),2,encodedRle.data()+1,3) &&
            encodedRle==beforeRle,"RLE shifted input/output alias rejected");

        std::array<uint8_t,8> encodedLz{{0x00,0x41,0,0,0,0,0,0}};
        const auto beforeLz=encodedLz;
        uint8_t decodedLz=0;
        Chk(DecodeLz(encodedLz.data(),2,&decodedLz,1) && decodedLz==0x41,
            "LZ independent output roundtrip");
        Chk(!DecodeLz(encodedLz.data(),2,encodedLz.data(),1) &&
            encodedLz==beforeLz,"LZ exact input/output alias rejected");
        Chk(!DecodeLz(encodedLz.data(),2,encodedLz.data()+1,1) &&
            encodedLz==beforeLz,"LZ shifted input/output alias rejected");
    }
    Chk(!ValidBlockEncoding(Enc::Entropy,16,0,0),"minimum entropy zero");
    Chk(!ValidBlockEncoding(Enc::Entropy,16,1,0),"minimum entropy one");
    Chk(!ValidBlockEncoding(Enc::Entropy,16,2,0),"minimum entropy two");
    Chk(!ValidBlockEncoding(Enc::Entropy,16,3,0),"minimum entropy three");
    Chk(!ValidBlockEncoding(Enc::Entropy,16,4,0),"minimum entropy four");
    Chk(ValidBlockEncoding(Enc::Entropy,16,5,0),"minimum entropy five");
    Chk(ValidBlockEncoding(Enc::Entropy,16,6,0),"minimum entropy six");
    Chk(!ValidBlockEncoding(Enc::Rle,16,0,0),"minimum RLE zero");
    Chk(!ValidBlockEncoding(Enc::Rle,16,1,0),"minimum RLE one");
    Chk(ValidBlockEncoding(Enc::Rle,16,2,0),"minimum RLE two");
    Chk(ValidBlockEncoding(Enc::Rle,16,3,0),"minimum RLE three");
    Chk(!ValidBlockEncoding(Enc::Lz,16,0,0),"minimum LZ zero");
    Chk(!ValidBlockEncoding(Enc::Lz,16,1,0),"minimum LZ one");
    Chk(ValidBlockEncoding(Enc::Lz,16,2,0),"minimum LZ two");
    Chk(!ValidBlockEncoding(Enc::Entropy,0,5,0),"minimum entropy zero decoded");
    {
        std::vector<uint8_t> source(8192);
        for(size_t i=0;i<source.size();++i) source[i]=static_cast<uint8_t>((i*13+i/17)%251);
        Encoder entropy;
        const bool encoded=EncodeForced(Enc::Entropy,source.data(),static_cast<uint32_t>(source.size()),entropy);
        Chk(encoded && entropy.records.size()==1 && entropy.logical==source.size(),"forced entropy logical accounting");
        if(encoded) {
            std::vector<uint8_t> decoded(source.size());
            Chk(DecodeEntropy(entropy.payload.data(),static_cast<uint32_t>(entropy.payload.size()),decoded.data(),static_cast<uint32_t>(decoded.size()))&&decoded==source,"forced entropy byte exact");
            auto damaged=entropy.payload; damaged[0]=1;
            Chk(!DecodeEntropy(damaged.data(),static_cast<uint32_t>(damaged.size()),decoded.data(),static_cast<uint32_t>(decoded.size())),"entropy rejects noncanonical first byte");
            Chk(!DecodeEntropy(entropy.payload.data(),4,decoded.data(),static_cast<uint32_t>(decoded.size())),"entropy rejects truncated header");
            std::vector<uint8_t> overlap((std::max)(entropy.payload.size(),source.size())+1,0);
            std::memcpy(overlap.data(),entropy.payload.data(),entropy.payload.size());
            const auto original=overlap;
            Chk(!DecodeEntropy(overlap.data(),static_cast<uint32_t>(entropy.payload.size()),
                               overlap.data(),static_cast<uint32_t>(source.size())) &&
                overlap==original,"entropy rejects exact input/output alias without mutation");
            Chk(!DecodeEntropy(overlap.data(),static_cast<uint32_t>(entropy.payload.size()),
                               overlap.data()+1,static_cast<uint32_t>(source.size())) &&
                overlap==original,"entropy rejects shifted overlap without mutation");
        }
    }
    // Invalid *late* tokens must fail without modifying any output byte.
    {
        const std::array<uint8_t,4> sentinel{{0xee,0xee,0xee,0xee}};
        std::array<uint8_t,4> output = sentinel;
        const std::array<uint8_t,3> rleTruncated{{0x00,0x41,0x80}};
        Chk(!DecodeRle(rleTruncated.data(),3,output.data(),4) && output==sentinel,
            "RLE malformed late run cannot publish partial output");
        const std::array<uint8_t,5> rleMissing{{0x00,0x41,0x00,0x42,0x00}};
        Chk(!DecodeRle(rleMissing.data(),5,output.data(),3) && output==sentinel,
            "RLE malformed final literal cannot publish partial output");
        const std::array<uint8_t,3> lzTruncated{{0x00,0x41,0x80}};
        Chk(!DecodeLz(lzTruncated.data(),3,output.data(),4) && output==sentinel,
            "LZ truncated final match cannot publish partial output");
        const std::array<uint8_t,5> lzBadDistance{{0x00,0x41,0x80,0x02,0x00}};
        Chk(!DecodeLz(lzBadDistance.data(),5,output.data(),4) && output==sentinel,
            "LZ late invalid backward reference cannot publish partial output");
        const std::array<uint8_t,5> lzValidMatch{{0x00,0x41,0x80,0x01,0x00}};
        Chk(DecodeLz(lzValidMatch.data(),5,output.data(),4) &&
            output==std::array<uint8_t,4>{{0x41,0x41,0x41,0x41}},
            "LZ preflight preserves valid overlapping match decoding");
    }
    // Exact entropy decoding across boundaries and data distributions.
    for (uint32_t n : {uint32_t{1},uint32_t{2},uint32_t{3},uint32_t{5},
                       uint32_t{31},uint32_t{256},uint32_t{4096},uint32_t{65536}}) {
        std::vector<uint8_t> original(n);
        for(uint32_t i=0;i<n;++i) original[i]=static_cast<uint8_t>((i*37u+(i>>3))&255u);
        Encoder e;
        const bool accepted=EncodeForced(Enc::Entropy,original.data(),n,e);
        std::vector<uint8_t> output(n,0);
        const bool exact=accepted&&e.records.size()==1&&
            DecodeEntropy(e.payload.data(),static_cast<uint32_t>(e.payload.size()),
                          output.data(),n)&&output==original;
        Chk(exact,"forced entropy varied-length byte exact");
    }
    std::mt19937 rng(1234);
    std::vector<std::vector<uint8_t>> blocks;
    // zero block
    blocks.emplace_back(4096, 0);
    // constant block
    blocks.emplace_back(4096, 0xAB);
    // repeat block (period 64)
    { std::vector<uint8_t> b(4096); for (size_t i = 0; i < b.size(); ++i) b[i] = (uint8_t)(i % 64); blocks.push_back(b); }
    // random (incompressible -> RAW)
    { std::vector<uint8_t> b(4096); for (auto& x : b) x = (uint8_t)rng(); blocks.push_back(b); }
    // duplicate of the random block (-> DICTIONARY)
    blocks.push_back(blocks.back());

    // Invalid block requests must not enter a persisted v2 directory.
    {
        Encoder invalid;
        const uint8_t byte = 42;
        invalid.encodeBlock(&byte, 0);
        Chk(invalid.records.empty(), "REAPSELF ignore zero-length block");
        invalid.encodeBlock(nullptr, 32);
        Chk(invalid.records.empty(), "REAPSELF reject null nonempty block");
        invalid.logical = UINT64_MAX - 1;
        invalid.encodeBlock(&byte, 2);
        Chk(invalid.records.empty(), "REAPSELF reject wrapped logical address");
        Chk(invalid.logical == UINT64_MAX - 1, "REAPSELF failed encode preserves offset");
        invalid.logical = 0;
        invalid.encodeBlock(&byte, 1);
        Chk(invalid.records.size() == 1, "REAPSELF accepts valid block after rejection");
        Chk(invalid.logical == 1, "REAPSELF advances accepted block offset");
        Container validAfterRejection;
        validAfterRejection.build(invalid);
        Chk(validAfterRejection.parse(), "REAPSELF rejects invalid inputs without poisoning container");
    }

    {
        Encoder empty;
        Container rejectedEmpty;
        rejectedEmpty.build(empty);
        Chk(!rejectedEmpty.parse(), "v2 empty record directory rejected");
    }

    {
        Encoder ordered;
        const auto& random = blocks[3];
        ordered.encodeBlock(random.data(), static_cast<uint32_t>(random.size()));
        const auto offset=ordered.payload.size();
        ordered.encodeBlock(blocks[0].data(), static_cast<uint32_t>(blocks[0].size()));
        ordered.encodeBlock(random.data(), static_cast<uint32_t>(random.size()));
        Chk(offset>0 && ordered.records.size()==3 && ordered.records[1].enc==Enc::Zero &&
            ordered.records[1].payloadOffset==offset,"zero after payload uses canonical offset");
        Chk(ordered.records.size()==3 && ordered.records[2].enc==Enc::Dictionary &&
            ordered.records[2].payloadOffset==offset,"dictionary after payload uses canonical offset");
        Container packed; packed.build(ordered);
        const bool parsed=packed.parse();
        Chk(parsed,"mixed zero and dictionary directory parses");
        if(parsed) {
            Decoder reader(packed.payload,packed.records);
            std::vector<uint8_t> actual;
            Chk(reader.resolve(1,actual)&&actual==blocks[0]&&reader.resolve(2,actual)&&actual==random,
                "mixed records reconstruct exactly");
        }
    }

    // Inject a candidate hash collision: never reuse the wrong source bytes,
    // then allow a duplicate of the new RAW block to reference its own record.
    {
        std::vector<uint8_t> candidate(4096), alternate(4096);
        std::mt19937 collisionRng(7109);
        for (auto& v : candidate) v = static_cast<uint8_t>(collisionRng());
        for (auto& v : alternate) v = static_cast<uint8_t>(collisionRng());
        Encoder collision;
        collision.encodeBlock(candidate.data(),static_cast<uint32_t>(candidate.size()));
        Chk(collision.records.size()==1&&collision.records[0].enc==Enc::Raw,"collision fixture raw candidate");
        collision.dict[BlockHash(alternate.data(),alternate.size())]=0;
        collision.encodeBlock(alternate.data(),static_cast<uint32_t>(alternate.size()));
        Chk(collision.records.size()==2&&collision.records[1].enc==Enc::Raw,"hash collision does not reuse wrong bytes");
        collision.encodeBlock(alternate.data(),static_cast<uint32_t>(alternate.size()));
        Chk(collision.records.size()==3&&collision.records[2].enc==Enc::Dictionary&&collision.records[2].ref==1,
            "collision recovery uses latest exact raw candidate");
        Container package; package.build(collision);
        const bool parsed=package.parse();
        Chk(parsed,"collision recovery package parses");
        if (parsed) {
            Decoder loader(package.payload,package.records);
            std::vector<uint8_t> restored;
            Chk(loader.resolve(2,restored)&&restored==alternate,"collision recovery is byte exact");
        }
    }

    // Encoder-supplied directory corruption must never become a serialized
    // container, even if it has not yet reached the reader's parse gate.
    {
        Encoder source;
        const uint8_t sample[] = {1,2,3,4,5,6,7,8};
        source.encodeBlock(sample,8);
        Container good;
        Chk(good.tryBuild(source) && good.parse(),"valid encoder geometry published");
        Encoder bad=source;
        bad.records[0].payloadOffset=1;
        Container rejected;
        Chk(!rejected.tryBuild(bad) && rejected.bytes.empty() &&
            rejected.records.empty() && rejected.payload.empty(),
            "stale payload offset never published");
        bad=source; bad.records[0].logicalOffset=1;
        Chk(!rejected.tryBuild(bad) && rejected.bytes.empty(),
            "noncontiguous logical range never published");
        bad=source; bad.logical=9;
        Chk(!rejected.tryBuild(bad) && rejected.bytes.empty(),
            "mismatched declared logical size never published");
        bad=source; bad.records[0].enc=Enc::Dictionary;
        bad.records[0].encodedBytes=0; bad.records[0].ref=0;
        bad.payload.clear();
        Chk(!rejected.tryBuild(bad) && rejected.bytes.empty(),
            "self-referential dictionary never published");
        bad=source; bad.payload.push_back(99);
        Chk(!rejected.tryBuild(bad) && rejected.bytes.empty(),
            "unreferenced trailing payload cannot enter container");
        Chk(good.tryBuild(source) && good.parse(),
            "rejected directory cannot poison subsequent valid build");
    }
    Encoder enc;
    for (const auto& b : blocks) enc.encodeBlock(b.data(), (uint32_t)b.size());

    Container c; c.build(enc);
    Container c2; c2.bytes = c.bytes;
    Chk(c2.parse(), "container parse");

    Decoder dec(c2.payload, c2.records);
    bool allExact = true;
    std::vector<uint8_t> out;
    for (size_t i = 0; i < blocks.size(); ++i) {
        if (!dec.resolve((uint32_t)i, out) || out != blocks[i]) allExact = false;
    }
    Chk(allExact, "byte-exact reconstruction of all blocks");
    Chk(c2.records.size() == blocks.size(), "record count");
    // self-contained: decode works with only container bytes (no source)
    Chk(dec.resolve(0, out) && out == blocks[0], "self-contained decode (no source)");
    // compression actually happened (payload < total raw)
    size_t raw = 0; for (const auto& b : blocks) raw += b.size();
    Chk(c2.payload.size() < raw, "payload smaller than raw (compression)");
    std::printf("raw=%zu payload=%zu records=%zu failures=%d\n",
                raw, c2.payload.size(), c2.records.size(), g_fail);

    // In-memory v2 container must reject malformed directory records.
    {
        const auto reject = [&](size_t byteOffset, uint8_t value, const char* name) {
            Container corrupt;
            corrupt.bytes = c.bytes;
            if (byteOffset >= corrupt.bytes.size()) { Chk(false, name); return; }
            corrupt.bytes[byteOffset] = value;
            Chk(!corrupt.parse(), name);
        };
        // Header 24B; each directory record 29B, decodedBytes at +16.
        Chk(c.bytes.size() >= 24 + 29, "v2 first record present");
        if (c.bytes.size() >= 24 + 29) {
            reject(24 + 17, 0, "v2 zero-size block rejected");
            reject(24 + 0, 1, "v2 noncontiguous logical offset rejected");
            reject(24 + 8, 1, "v2 noncontiguous payload offset rejected");
            reject(24 + 28, 0xff, "v2 unknown encoding rejected");
            reject(24 + 24, 1, "v2 zero noncanonical reference rejected");
            reject(24 + 20, 1, "v2 zero block with payload rejected");
            reject(8, 1, "v2 older version rejected");
            reject(0, 0, "v2 corrupt magic rejected");
            reject(12, 0xff, "v2 oversized directory count rejected");
            Container truncated; truncated.bytes = c.bytes;
            truncated.bytes.pop_back();
            Chk(!truncated.parse(), "v2 truncated container rejected");
            Container extended; extended.bytes = c.bytes;
            extended.bytes.push_back(0);
            Chk(!extended.parse(), "v2 trailing data rejected");
            Container unchanged; unchanged.bytes = c.bytes;
            Chk(unchanged.parse(), "v2 original remains valid");
        }
    }

    // Encoding metadata is checked at directory admission, before output allocation.
    Chk(ValidBlockEncoding(Enc::Zero, 4096, 0, 0), "metadata zero valid");
    Chk(!ValidBlockEncoding(Enc::Zero,4096,0,3), "metadata zero noncanonical reference");
    Chk(!ValidBlockEncoding(Enc::Constant,4096,1,3), "metadata constant noncanonical reference");
    Chk(!ValidBlockEncoding(Enc::Raw,8,8,1), "metadata raw noncanonical reference");
    Chk(!ValidBlockEncoding(Enc::Entropy,8,5,1), "metadata entropy noncanonical reference");
    Chk(!ValidBlockEncoding(Enc::Rle,8,2,1), "metadata RLE noncanonical reference");
    Chk(!ValidBlockEncoding(Enc::Lz,8,2,1), "metadata LZ noncanonical reference");

    Chk(!ValidBlockEncoding(Enc::Zero, 4096, 1, 0), "metadata zero payload forbidden");
    Chk(ValidBlockEncoding(Enc::Constant, 4096, 1, 0), "metadata constant valid");
    Chk(!ValidBlockEncoding(Enc::Constant, 4096, 0, 0), "metadata constant requires byte");
    Chk(ValidBlockEncoding(Enc::Repeat, 4096, 8, 8), "metadata repeat valid");
    Chk(!ValidBlockEncoding(Enc::Repeat, 8, 8, 8), "repeat full-length period rejected");
    Chk(!ValidBlockEncoding(Enc::Repeat, 7, 3, 3), "repeat non-divisor period rejected");
    Chk(ValidBlockEncoding(Enc::Repeat, 9, 3, 3), "repeat exact divisor permitted");
    Chk(!ValidBlockEncoding(Enc::Repeat, 9, 4, 3), "repeat payload-period mismatch rejected");
    Chk(!ValidBlockEncoding(Enc::Repeat, 4096, 0, 0), "metadata repeat zero period");
    Chk(!ValidBlockEncoding(Enc::Repeat, 4, 8, 8), "metadata repeat period over block");
    Chk(ValidBlockEncoding(Enc::Raw, 8, 8, 0), "metadata raw valid");
    Chk(!ValidBlockEncoding(Enc::Raw, 8, 7, 0), "metadata raw truncated");
    Chk(ValidBlockEncoding(Enc::Bitpack, 8, 4, 4), "metadata bitpack valid");
    Chk(!ValidBlockEncoding(Enc::Bitpack, 8, 5, 4), "metadata bitpack wrong length");
    Chk(!ValidBlockEncoding(Enc::Delta, 8, 0, 0), "metadata delta invalid bit width");
    Chk(ValidBlockEncoding(Enc::Delta, 8, 5, 4), "metadata delta valid");
    Chk(!ValidBlockEncoding(Enc::Lz, 16, 0, 0), "metadata lz empty stream");
    Chk(!ValidBlockEncoding(Enc::Entropy, 16, 0, 0), "metadata entropy empty stream");
    Chk(!ValidBlockEncoding(static_cast<Enc>(0xff), 16, 1, 0), "metadata unknown encoding");
    Chk(!ValidBlockEncoding(Enc::Zero, 0, 0, 0), "metadata zero-length block");

    {
        // First directory record is a 4096-byte ZERO block with no payload.
        // Reclassifying it must fail when the encoding requires payload bytes.
        Container invalidConstant; invalidConstant.bytes = c.bytes;
        invalidConstant.bytes[24 + 28] = static_cast<uint8_t>(Enc::Constant);
        Chk(!invalidConstant.parse(), "v2 parser rejects constant without byte");
        Container invalidRepeat; invalidRepeat.bytes = c.bytes;
        invalidRepeat.bytes[24 + 28] = static_cast<uint8_t>(Enc::Repeat);
        Chk(!invalidRepeat.parse(), "v2 parser rejects repeat with zero period");
        Container invalidLz; invalidLz.bytes = c.bytes;
        invalidLz.bytes[24 + 28] = static_cast<uint8_t>(Enc::Lz);
        Chk(!invalidLz.parse(), "v2 parser rejects empty lz stream");
        Container invalidBitpack; invalidBitpack.bytes = c.bytes;
        invalidBitpack.bytes[24 + 28] = static_cast<uint8_t>(Enc::Bitpack);
        Chk(!invalidBitpack.parse(), "v2 parser rejects zero-width bitpack");
    }

    // REAPSELF LZ format: malformed input must fail without reading past the stream.
    {
        uint8_t decoded[16] = {};
        const uint8_t tokenOnly[] = {0x80};
        const uint8_t oneDistanceByte[] = {0x80, 0x01};
        const uint8_t zeroDistance[] = {0x80, 0x00, 0x00};
        const uint8_t forwardReference[] = {0x80, 0x01, 0x00};
        const uint8_t literalOnly[] = {0x02, 'a', 'b', 'c'};
        const uint8_t shortLiteral[] = {0x02, 'a', 'b'};
        const uint8_t overlapping[] = {0x00, 'A', 0x80, 0x01, 0x00};
        const uint8_t trailing[] = {0x00, 'A', 0x00, 'B'};
        Chk(!DecodeLz(tokenOnly, 1, decoded, 3), "LZ truncated match token");
        Chk(!DecodeLz(oneDistanceByte, 2, decoded, 3), "LZ truncated match distance");
        Chk(!DecodeLz(zeroDistance, 3, decoded, 3), "LZ zero back-reference rejected");
        Chk(!DecodeLz(forwardReference, 3, decoded, 3), "LZ forward reference rejected");
        Chk(!DecodeLz(shortLiteral, 3, decoded, 3), "LZ truncated literal rejected");
        Chk(!DecodeLz(literalOnly, 4, decoded, 2), "LZ oversized literal rejected");
        Chk(DecodeLz(literalOnly, 4, decoded, 3), "LZ exact literal accepted");
        Chk(decoded[0] == 'a' && decoded[2] == 'c', "LZ literal bytes exact");
        Chk(DecodeLz(overlapping, 5, decoded, 4), "LZ overlapping match accepted");
        Chk(decoded[0] == 'A' && decoded[1] == 'A' &&
            decoded[2] == 'A' && decoded[3] == 'A', "LZ overlap bytes exact");
        Chk(!DecodeLz(trailing, 4, decoded, 1), "LZ trailing input rejected");
        Chk(!DecodeLz(nullptr, 1, decoded, 1), "LZ null nonempty input rejected");
        Chk(!DecodeLz(literalOnly, 4, nullptr, 3), "LZ null nonempty output rejected");
        std::vector<uint8_t> lzEncoded;
        std::vector<uint8_t> repeating(4096, 'R');
        Chk(EncodeLz(repeating.data(), static_cast<uint32_t>(repeating.size()), lzEncoded),
            "LZ repetitive data compressible");
        std::vector<uint8_t> roundtrip(repeating.size(), 0);
        Chk(!lzEncoded.empty() &&
            DecodeLz(lzEncoded.data(), static_cast<uint32_t>(lzEncoded.size()),
                     roundtrip.data(), static_cast<uint32_t>(roundtrip.size())),
            "LZ compressed data decodes");
        Chk(roundtrip == repeating, "LZ compressed reconstruction byte exact");
    }

    // ---- Streaming (disk-backed) round-trip: source unavailable after encode ----
    const std::string base = (std::filesystem::temp_directory_path() / "reap_stream_test").string();
    std::remove((base + ".idx").c_str()); std::remove((base + ".bin").c_str());
    std::vector<std::vector<uint8_t>> expectedStreamBlocks;
    {
        StreamingEncoder se;
        Chk(se.open(base), "stream open");
        std::mt19937 rng2(99);
        expectedStreamBlocks.reserve(2000);
        for (int t = 0; t < 2000; ++t) {
            std::vector<uint8_t> b(4096);
            int kind = t % 5;
            if (kind == 0) { /* zeros */ }
            else if (kind == 1) std::memset(b.data(), 0x5A, b.size());
            else if (kind == 2) for (size_t i=0;i<b.size();++i) b[i]=(uint8_t)(i%32);
            else for (auto& x : b) x = (uint8_t)rng2();
            expectedStreamBlocks.push_back(b);
            se.encodeBlock(b.data(), (uint32_t)b.size());
        }
        Chk(se.finalize(), "stream finalize");
    }
    // Source vectors above are the only "original"; decoder uses only the files.
    {
        StreamingDecoder sd;
        Chk(sd.open(base), "stream decoder open");
        bool exact = true;
        size_t verified = 0;
        size_t randomVerified = 0;
        std::vector<uint8_t> out;
        for (size_t i = 0; i < expectedStreamBlocks.size(); ++i) {
            if (!sd.resolve(static_cast<uint64_t>(i), out) || out != expectedStreamBlocks[i]) {
                exact = false;
                break;
            }
            ++verified;
            if (i % 5 >= 3) ++randomVerified;
        }
        Chk(exact, "stream byte-exact all 2000 blocks");
        Chk(verified == 2000, "stream verified every block");
        Chk(randomVerified == 800, "stream verified all random blocks");
        Chk(sd.recordCount==2000, "stream record count");
        // Fifteen concurrent readers share one pair of seekable file streams.
        // Each worker tests independent block indices against the original bytes.
        std::array<unsigned char,15> workerOk{};
        std::vector<std::thread> readers;
        readers.reserve(workerOk.size());
        for (std::size_t t=0;t<workerOk.size();++t) {
            readers.emplace_back([&,t]() {
                bool pass=true;
                std::vector<uint8_t> actual;
                for (std::size_t n=0;n<60;++n) {
                    const auto idx=(t*131+n*199)%expectedStreamBlocks.size();
                    if (!sd.resolve(idx,actual) || actual!=expectedStreamBlocks[idx]) {
                        pass=false;break;
                    }
                }
                workerOk[t] = pass ? 1 : 0;
            });
        }
        for(auto& reader:readers) reader.join();
        for (std::size_t t=0;t<workerOk.size();++t)
            Chk(workerOk[t]==1, "stream concurrent worker exact reconstruction");
        sd.close();
    }
    // Kicker B10: 15 stream-directory boundaries and output preservation checks.
    {
        StreamingDecoder index;
        Chk(index.open(base),"directory indexed open");
        Chk(index.recordCount==2000,"directory expected record count");
        uint64_t lo=0,po=0;uint32_t dec=0,eb=0,ref=0;Enc enc{};
        Chk(index.readRecord(0,lo,po,dec,eb,ref,enc),"directory first record readable");
        Chk(lo==0,"directory first logical offset");
        Chk(dec==4096,"directory first decoded bytes");
        Chk(index.readRecord(1,lo,po,dec,eb,ref,enc),"directory second record readable");
        Chk(lo==4096,"directory next logical offset");
        Chk(dec==4096,"directory next decoded bytes");
        Chk(index.readRecord(1999,lo,po,dec,eb,ref,enc),"directory last record readable");
        Chk(lo==uint64_t(1999)*4096,"directory last logical offset");
        Chk(!index.readRecord(2000,lo,po,dec,eb,ref,enc),"directory first out-of-range rejected");
        std::vector<uint8_t> sentinel{1,2,3,4};
        Chk(!index.resolve(2000,sentinel),"directory invalid resolution rejected");
        Chk(sentinel==std::vector<uint8_t>({1,2,3,4}),"directory invalid resolution preserves output");
        Chk(!index.resolve(UINT64_MAX,sentinel),"directory max identifier rejected");
        index.close();
        Chk(!index.resolve(0,sentinel) && sentinel==std::vector<uint8_t>({1,2,3,4}),
            "directory closed resolution rejected without output mutation");
    }
    // Reject a forged disk directory encoding before decoding any payload.
    {
        const std::string index = base + ".idx";
        bool wrote = false;
        {
            std::fstream file(index, std::ios::binary | std::ios::in | std::ios::out);
            if (file) {
                file.seekp(12 + 28); // first record encoding byte
                file.put(static_cast<char>(Enc::Constant)); // invalid: encodedBytes == 0
                wrote = file.good();
            }
        }
        Chk(wrote, "stream corruption fixture written");
        if (wrote) {
            StreamingDecoder corrupt;
            Chk(!corrupt.open(base), "stream rejects constant without payload");
        }
        bool restored = false;
        {
            std::fstream file(index, std::ios::binary | std::ios::in | std::ios::out);
            if (file) {
                file.seekp(12 + 28);
                file.put(static_cast<char>(Enc::Zero));
                restored = file.good();
            }
        }
        Chk(restored, "stream corruption fixture restored");
        if (restored) {
            StreamingDecoder recovered;
            Chk(recovered.open(base), "stream accepts restored directory");
        }
    }

    // Dictionary-chain admission and resolution have identical depth limits.
    {
        const std::string chain = base + "_chain";
        auto writeChain = [&](uint32_t count) {
            FILE* ix=std::fopen((chain+".idx").c_str(),"wb");
            FILE* payload=std::fopen((chain+".bin").c_str(),"wb");
            bool success=ix && payload;
            if (success) success=std::fwrite("REAPSELF",1,8,ix)==8 && WU32(ix,2);
            for (uint32_t i=0;success && i<count;++i) {
                const uint8_t tag[4]={static_cast<uint8_t>(i?Enc::Dictionary:Enc::Zero),0,0,0};
                success=WU64(ix,uint64_t(i)*4) && WU64(ix,0) && WU32(ix,4) &&
                    WU32(ix,0) && WU32(ix,i?i-1:0) && std::fwrite(tag,1,4,ix)==4;
            }
            if (success) success=WU64(ix,count) && WU64(ix,0) && WU64(ix,0);
            if (ix && std::fclose(ix)!=0) success=false;
            if (payload && std::fclose(payload)!=0) success=false;
            return success;
        };
        Chk(writeChain(65),"write 64-hop dictionary fixture");
        {
            StreamingDecoder decoder;
            std::vector<uint8_t> out{42};
            Chk(decoder.open(chain) && decoder.resolve(64,out) &&
                out==std::vector<uint8_t>(4,0),"64-hop dictionary admitted and resolved");
        }
        Chk(writeChain(66),"write 65-hop dictionary fixture");
        {
            StreamingDecoder decoder;
            Chk(!decoder.open(chain),"65-hop dictionary rejected on admission");
            Chk(!decoder.ok && !decoder.idx && !decoder.bin,
                "failed dictionary admission closes both package files");
        }
        std::remove((chain+".idx").c_str());
        std::remove((chain+".bin").c_str());
    }

    // A valid footer cannot certify an empty stand-alone model package.
    {
        const std::string noBlocks = base + "_empty";
        std::remove((noBlocks + ".idx").c_str());
        std::remove((noBlocks + ".bin").c_str());
        {
            StreamingEncoder empty;
            Chk(empty.open(noBlocks), "empty stream opened");
            Chk(!empty.finalize(), "empty stream cannot finalize as a model package");
        }
        {
            StreamingDecoder rejected;
            Chk(!rejected.open(noBlocks), "empty disk-backed record directory rejected");
        }
        std::remove((noBlocks + ".idx").c_str());
        std::remove((noBlocks + ".bin").c_str());
    }

    // Empty streaming basenames are forbidden and cannot access implicit files.
    {
        StreamingEncoder encoder;
        Chk(!encoder.open(""),"empty encoder base rejected");
        Chk(encoder.idx==nullptr && encoder.bin==nullptr,"empty encoder handles closed");
        StreamingDecoder decoder;
        Chk(!decoder.open(""),"empty decoder base rejected");
        Chk(decoder.idx==nullptr && decoder.bin==nullptr,"empty decoder handles closed");
    }

    {
        const std::string bounded=base+"_workspace";
        std::vector<uint8_t> source(4096,0), decoded{7,8};
        StreamingEncoder writer;
        Chk(writer.open(bounded),"workspace writer open");
        writer.encodeBlock(source.data(),static_cast<uint32_t>(source.size()));
        Chk(writer.finalize(),"workspace writer finalize");
        StreamingDecoder reader;
        Chk(!reader.ok,"workspace closed initial state");
        Chk(!reader.setBlockWorkspaceLimit(0),"workspace zero limit rejected");
        Chk(reader.setBlockWorkspaceLimit(4095),"workspace configured below block");
        Chk(!reader.open(bounded),"workspace undersized rejected");
        Chk(!reader.ok && reader.recordCount==0,"workspace failure closes reader");
        Chk(!reader.resolve(0,decoded),"workspace closed resolve rejected");
        Chk(decoded==std::vector<uint8_t>({7,8}),"workspace failed resolve preserves output");
        Chk(reader.setBlockWorkspaceLimit(4096),"workspace exact bound configured");
        Chk(reader.open(bounded),"workspace exact zero block admitted");
        Chk(!reader.setBlockWorkspaceLimit(8192),"workspace live change rejected");
        Chk(reader.resolve(0,decoded) && decoded==source,"workspace exact decode");
        reader.close();
        Chk(reader.setBlockWorkspaceLimit(8192),"workspace reconfiguration after close");
        Chk(reader.open(bounded) && reader.resolve(0,decoded) && decoded==source,"workspace reopen exact");
        reader.close();
        std::remove((bounded+".idx").c_str());
        std::remove((bounded+".bin").c_str());
    }

    // Resource-owning stream handles must never be copied or leaked.
    static_assert(!std::is_copy_constructible<StreamingEncoder>::value, "encoder ownership must be unique");
    static_assert(!std::is_copy_assignable<StreamingEncoder>::value, "encoder ownership must be unique");
    static_assert(!std::is_copy_constructible<StreamingDecoder>::value, "decoder ownership must be unique");
    static_assert(!std::is_copy_assignable<StreamingDecoder>::value, "decoder ownership must be unique");
    {
        StreamingDecoder autoCloser;
        Chk(autoCloser.open(base), "stream decoder RAII open");
        Chk(autoCloser.recordCount == 2000, "stream decoder RAII metadata");
        // No explicit close: destructor closes both file handles.
    }
    const std::string abandoned = base + "_abandoned";
    std::remove((abandoned + ".idx").c_str());
    std::remove((abandoned + ".bin").c_str());
    {
        StreamingEncoder autoCloser;
        Chk(autoCloser.open(abandoned), "stream encoder RAII open");
        const uint8_t testBytes[4] = {1, 2, 3, 4};
        autoCloser.encodeBlock(testBytes, 4);
        // No finalize: destructor must still release file handles.
    }
    Chk(std::remove((abandoned + ".idx").c_str()) == 0, "stream encoder RAII closes index");
    Chk(std::remove((abandoned + ".bin").c_str()) == 0, "stream encoder RAII closes payload");
    Chk(std::remove((base + ".idx").c_str()) == 0, "stream decoder RAII closes index");
    Chk(std::remove((base + ".bin").c_str()) == 0, "stream decoder RAII closes payload");
    std::printf("STREAM failures=%d\n", g_fail);
    return g_fail ? 1 : 0;
}