// gguf_server_hotpatch.cpp - Implementation of server-side hotpatcher
#include "gguf_server_hotpatch.hpp"
#include "StreamingGGUFLoader.hpp"
#include <QJsonDocument>
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QDebug>
#include <QFile>
#include <QTimer>
#include <algorithm>
#include <limits>

GGUFServerHotpatch::GGUFServerHotpatch(QObject* parent)
    : QObject(parent)
{
    qInfo() << "[GGUFServerHotpatch] Initialized";
}

GGUFServerHotpatch::~GGUFServerHotpatch()
{
    QMutexLocker locker(&m_mutex);
    m_hotpatches.clear();
    m_responseCache.clear();
}

void GGUFServerHotpatch::addHotpatch(const ServerHotpatch& patch)
{
    QMutexLocker locker(&m_mutex);
    m_hotpatches[patch.name] = patch;
    qInfo() << "[GGUFServerHotpatch] Added hotpatch:" << patch.name;
}

void GGUFServerHotpatch::removeHotpatch(const QString& name)
{
    QMutexLocker locker(&m_mutex);
    if (m_hotpatches.remove(name)) {
        qInfo() << "[GGUFServerHotpatch] Removed hotpatch:" << name;
    }
}

void GGUFServerHotpatch::enableHotpatch(const QString& name, bool enable)
{
    QMutexLocker locker(&m_mutex);
    if (m_hotpatches.contains(name)) {
        m_hotpatches[name].enabled = enable;
        qInfo() << "[GGUFServerHotpatch] Hotpatch" << name << (enable ? "enabled" : "disabled");
    }
}

bool GGUFServerHotpatch::hasHotpatch(const QString& name) const
{
    QMutexLocker locker(&m_mutex);
    return m_hotpatches.contains(name);
}

ServerHotpatch GGUFServerHotpatch::getHotpatch(const QString& name) const
{
    QMutexLocker locker(&m_mutex);
    return m_hotpatches.value(name);
}

QStringList GGUFServerHotpatch::listHotpatches() const
{
    QMutexLocker locker(&m_mutex);
    return m_hotpatches.keys();
}

void GGUFServerHotpatch::clearAllHotpatches()
{
    QMutexLocker locker(&m_mutex);
    m_hotpatches.clear();
    qInfo() << "[GGUFServerHotpatch] All hotpatches cleared";
}

QJsonObject GGUFServerHotpatch::processRequest(const QJsonObject& request)
{
    QMutexLocker locker(&m_mutex);
    
    if (!m_enabled) {
        return request;
    }
    
    QElapsedTimer timer;
    timer.start();
    
    QJsonObject modified = request;
    
    // Apply default parameter overrides first
    for (auto it = m_defaultParams.constBegin(); it != m_defaultParams.constEnd(); ++it) {
        modified[it.key()] = QJsonValue::fromVariant(it.value());
    }
    
    // Apply hotpatches at PreRequest point
    for (const auto& patch : m_hotpatches) {
        if (!patch.enabled || patch.applicationPoint != HotpatchPoint::PreRequest) {
            continue;
        }
        
        switch (patch.transformType) {
            case ServerHotpatch::InjectSystemPrompt:
                modified = injectSystemPrompt(modified, patch.systemPromptInjection);
                break;
                
            case ServerHotpatch::ModifyParameter:
                modified = modifyParameter(modified, patch.parameterName, patch.parameterValue);
                break;
                
            default:
                break;
        }
        
        m_stats.patchesApplied++;
        emit hotpatchApplied(patch.name, HotpatchPoint::PreRequest);
    }
    
    m_stats.requestsProcessed++;
    
    qint64 elapsed = timer.nsecsElapsed() / 1000000;
    m_stats.avgProcessingTimeMs = (m_stats.avgProcessingTimeMs * (m_stats.requestsProcessed - 1) + elapsed) / m_stats.requestsProcessed;
    
    if (modified != request) {
        emit requestModified(request, modified);
    }
    
    return modified;
}

QJsonObject GGUFServerHotpatch::processResponse(const QJsonObject& response)
{
    QMutexLocker locker(&m_mutex);
    
    if (!m_enabled) {
        return response;
    }
    
    QElapsedTimer timer;
    timer.start();
    
    QJsonObject modified = response;
    
    // Apply hotpatches at PreResponse point
    for (const auto& patch : m_hotpatches) {
        if (!patch.enabled || patch.applicationPoint != HotpatchPoint::PreResponse) {
            continue;
        }
        
        switch (patch.transformType) {
            case ServerHotpatch::FilterResponse:
                modified = filterResponse(modified, patch.filterPatterns);
                break;
                
            default:
                break;
        }
        
        m_stats.patchesApplied++;
        emit hotpatchApplied(patch.name, HotpatchPoint::PreResponse);
    }
    
    m_stats.responsesProcessed++;
    
    qint64 elapsed = timer.nsecsElapsed() / 1000000;
    m_stats.avgProcessingTimeMs = (m_stats.avgProcessingTimeMs * (m_stats.responsesProcessed - 1) + elapsed) / m_stats.responsesProcessed;
    
    if (modified != response) {
        emit responseModified(response, modified);
    }
    
    return modified;
}

QByteArray GGUFServerHotpatch::processStreamChunk(const QByteArray& chunk, int chunkIndex)
{
    QMutexLocker locker(&m_mutex);
    
    if (!m_enabled) {
        return chunk;
    }
    
    m_currentChunkIndex = chunkIndex;
    QByteArray modified = chunk;
    
    // Check for stream termination patches (RST injection)
    for (const auto& patch : m_hotpatches) {
        if (!patch.enabled || patch.applicationPoint != HotpatchPoint::StreamChunk) {
            continue;
        }
        
        if (patch.transformType == ServerHotpatch::TerminateStream) {
            if (patch.abortAfterChunks > 0 && chunkIndex >= patch.abortAfterChunks) {
                emit streamTerminated(chunkIndex, "RST Injection: " + patch.name);
                return QByteArray(); // Empty = terminate stream
            }
        }
        
        // Apply custom transform if provided
        bool applied = false;
        if (patch.customTransform) {
            const QByteArray before = modified;
            modified = patch.customTransform(modified);
            applied = (modified != before);
        }
        
        if (applied) {
            m_stats.patchesApplied++;
            emit hotpatchApplied(patch.name, HotpatchPoint::StreamChunk);
        }
    }
    
    m_stats.chunksProcessed++;
    if (modified != chunk) {
        const qsizetype common = std::min(modified.size(), chunk.size());
        quint64 changed = static_cast<quint64>(modified.size() > chunk.size()
            ? modified.size() - chunk.size()
            : chunk.size() - modified.size());
        for (qsizetype i = 0; i < common; ++i)
            if (modified.at(i) != chunk.at(i)) ++changed;
        m_stats.bytesPatched += changed;
    }
    
    return modified;
}

QByteArray GGUFServerHotpatch::patchRequestBytes(const QByteArray& requestData)
{
    QMutexLocker locker(&m_mutex);
    
    if (!m_enabled || m_defaultParams.isEmpty()) {
        return requestData;
    }
    
    QByteArray modified = requestData;
    
    // Byte-level parameter patching (zero-copy when sizes match)
    for (auto it = m_defaultParams.constBegin(); it != m_defaultParams.constEnd(); ++it) {
        if (it.key() == "temperature") {
            // Example: patch "0.9" -> "0.5" for temperature override
            QByteArray pattern = "\"temperature\":0.9";
            QByteArray replacement = QString("\"temperature\":%1").arg(it.value().toDouble()).toUtf8();
            
            if (pattern.size() == replacement.size()) {
                modified = bytePatchInPlace(modified, pattern, replacement);
            }
        }
    }
    
    return modified;
}

QByteArray GGUFServerHotpatch::patchResponseBytes(const QByteArray& responseData)
{
    QMutexLocker locker(&m_mutex);
    
    if (!m_enabled) {
        return responseData;
    }
    
    QByteArray modified = responseData;
    
    // Apply response filtering at byte level
    for (const auto& patch : m_hotpatches) {
        if (!patch.enabled || patch.transformType != ServerHotpatch::FilterResponse) {
            continue;
        }
        
        for (const QString& pattern : patch.filterPatterns) {
            QByteArray patternBytes = pattern.toUtf8();
            QByteArray replacement(patternBytes.size(), '*');
            modified = bytePatchInPlace(modified, patternBytes, replacement);
        }
    }
    
    return modified;
}

void GGUFServerHotpatch::setDefaultParameter(const QString& name, const QVariant& value)
{
    QMutexLocker locker(&m_mutex);
    m_defaultParams[name] = value;
    qInfo() << "[GGUFServerHotpatch] Default parameter set:" << name << "=" << value;
}

void GGUFServerHotpatch::clearDefaultParameter(const QString& name)
{
    QMutexLocker locker(&m_mutex);
    m_defaultParams.remove(name);
}

QHash<QString, QVariant> GGUFServerHotpatch::getDefaultParameters() const
{
    QMutexLocker locker(&m_mutex);
    return m_defaultParams;
}

void GGUFServerHotpatch::setCachingEnabled(bool enable)
{
    QMutexLocker locker(&m_mutex);
    m_cachingEnabled = enable;
    qInfo() << "[GGUFServerHotpatch] Caching" << (enable ? "enabled" : "disabled");
}

bool GGUFServerHotpatch::isCachingEnabled() const
{
    QMutexLocker locker(&m_mutex);
    return m_cachingEnabled;
}

void GGUFServerHotpatch::clearCache()
{
    QMutexLocker locker(&m_mutex);
    m_responseCache.clear();
    qInfo() << "[GGUFServerHotpatch] Cache cleared";
}

QString GGUFServerHotpatch::getCacheKey(const QJsonObject& request) const
{
    QJsonDocument doc(request);
    QByteArray json = doc.toJson(QJsonDocument::Compact);
    return QString(QCryptographicHash::hash(json, QCryptographicHash::Sha256).toHex());
}

bool GGUFServerHotpatch::hasCachedResponse(const QString& key) const
{
    QMutexLocker locker(&m_mutex);
    return m_responseCache.contains(key);
}

QJsonObject GGUFServerHotpatch::getCachedResponse(const QString& key)
{
    QMutexLocker locker(&m_mutex);
    
    if (m_responseCache.contains(key)) {
        m_stats.cacheHits++;
        emit cacheHit(key);
        return m_responseCache[key];
    }
    
    m_stats.cacheMisses++;
    return QJsonObject();
}

void GGUFServerHotpatch::cacheResponse(const QString& key, const QJsonObject& response)
{
    QMutexLocker locker(&m_mutex);
    
    if (m_cachingEnabled) {
        m_responseCache[key] = response;
    }
}

GGUFServerHotpatch::Stats GGUFServerHotpatch::getStatistics() const
{
    QMutexLocker locker(&m_mutex);
    return m_stats;
}

void GGUFServerHotpatch::resetStatistics()
{
    QMutexLocker locker(&m_mutex);
    m_stats = Stats();
    qInfo() << "[GGUFServerHotpatch] Statistics reset";
}

void GGUFServerHotpatch::setEnabled(bool enable)
{
    QMutexLocker locker(&m_mutex);
    m_enabled = enable;
    qInfo() << "[GGUFServerHotpatch] System" << (enable ? "enabled" : "disabled");
}

bool GGUFServerHotpatch::isEnabled() const
{
    QMutexLocker locker(&m_mutex);
    return m_enabled;
}

// Private helper methods

QByteArray GGUFServerHotpatch::bytePatchInPlace(const QByteArray& data, const QByteArray& pattern, const QByteArray& replacement)
{
    // In-place patches must preserve offsets; unequal replacements are rejected.
    if (pattern.isEmpty() || pattern.size() != replacement.size()) {
        return data;
    }
    
    QByteArray result = data;
    qint64 pos = 0;
    
    while ((pos = findPattern(result, pattern, pos)) != -1) {
        std::memcpy(result.data() + pos, replacement.constData(), replacement.size());
        pos += replacement.size();
        m_stats.bytesPatched += replacement.size();
    }
    
    return result;
}

qint64 GGUFServerHotpatch::findPattern(const QByteArray& data, const QByteArray& pattern, qint64 startPos) const
{
    if (pattern.isEmpty() || startPos >= data.size()) {
        return -1;
    }
    
    const char* dataPtr = data.constData() + startPos;
    const char* patternPtr = pattern.constData();
    qint64 dataLen = data.size() - startPos;
    qint64 patternLen = pattern.size();
    
    for (qint64 i = 0; i <= dataLen - patternLen; ++i) {
        if (std::memcmp(dataPtr + i, patternPtr, patternLen) == 0) {
            return startPos + i;
        }
    }
    
    return -1;
}

QJsonObject GGUFServerHotpatch::injectSystemPrompt(const QJsonObject& request, const QString& prompt)
{
    QJsonObject modified = request;
    
    if (prompt.isEmpty()) {
        return modified;
    }
    
    // Inject system prompt into messages array
    if (modified.contains("messages")) {
        QJsonArray messages = modified["messages"].toArray();
        
        QJsonObject systemMsg;
        systemMsg["role"] = "system";
        systemMsg["content"] = prompt;
        
        messages.prepend(systemMsg);
        modified["messages"] = messages;
    } else {
        // Fallback: inject as prefix to prompt
        QString existingPrompt = modified["prompt"].toString();
        modified["prompt"] = prompt + "\n\n" + existingPrompt;
    }
    
    return modified;
}

QJsonObject GGUFServerHotpatch::modifyParameter(const QJsonObject& request, const QString& param, const QVariant& value)
{
    QJsonObject modified = request;
    modified[param] = QJsonValue::fromVariant(value);
    return modified;
}

QJsonObject GGUFServerHotpatch::filterResponse(const QJsonObject& response, const QStringList& patterns)
{
    QJsonObject modified = response;
    
    if (patterns.isEmpty()) {
        return modified;
    }
    
    // Filter content field
    if (modified.contains("content")) {
        QString content = modified["content"].toString();
        
        for (const QString& pattern : patterns) {
            QString replacement(pattern.length(), '*');
            content.replace(pattern, replacement, Qt::CaseInsensitive);
        }
        
        modified["content"] = content;
    }
    
    // Filter choices array (OpenAI format)
    if (modified.contains("choices")) {
        QJsonArray choices = modified["choices"].toArray();
        
        for (int i = 0; i < choices.size(); ++i) {
            QJsonObject choice = choices[i].toObject();
            
            if (choice.contains("message")) {
                QJsonObject message = choice["message"].toObject();
                QString content = message["content"].toString();
                
                for (const QString& pattern : patterns) {
                    QString replacement(pattern.length(), '*');
                    content.replace(pattern, replacement, Qt::CaseInsensitive);
                }
                
                message["content"] = content;
                choice["message"] = message;
                choices[i] = choice;
            }
        }
        
        modified["choices"] = choices;
    }
    
    return modified;
}

// Direct Memory Manipulation API Implementation

void* GGUFServerHotpatch::attachToModelMemory(const QString& modelPath)
{
    QMutexLocker locker(&m_mutex);
    QFile modelFile(modelPath);
    if (!modelFile.open(QIODevice::ReadOnly)) {
        emit errorOccurred("Cannot attach to model memory: " + modelPath);
        return nullptr;
    }
    const qint64 size = modelFile.size();
    if (size <= 0 || size > std::numeric_limits<int>::max()) {
        emit errorOccurred("Model is empty or exceeds QByteArray addressability: " + modelPath);
        return nullptr;
    }
    const QByteArray data = modelFile.readAll();
    if (data.size() != size) {
        emit errorOccurred("Short read while attaching model: " + modelPath);
        return nullptr;
    }

    StreamingGGUFLoader indexer;
    if (!indexer.Open(modelPath) || !indexer.BuildTensorIndex()) {
        emit errorOccurred("Cannot attach model: GGUF tensor index validation failed");
        return nullptr;
    }
    const auto tensorIndex = indexer.GetTensorIndex();
    QHash<QString, size_t> offsets;
    QHash<QString, size_t> sizes;
    offsets.reserve(tensorIndex.size());
    sizes.reserve(tensorIndex.size());
    for (auto it = tensorIndex.constBegin(); it != tensorIndex.constEnd(); ++it) {
        if (it.value().absolute_offset > static_cast<quint64>(std::numeric_limits<size_t>::max())) {
            emit errorOccurred("Tensor offset exceeds host addressability: " + it.key());
            return nullptr;
        }
        if (it.value().size_bytes > static_cast<quint64>(std::numeric_limits<size_t>::max())) {
            emit errorOccurred("Tensor size exceeds host addressability: " + it.key());
            return nullptr;
        }
        offsets.insert(it.key(), static_cast<size_t>(it.value().absolute_offset));
        sizes.insert(it.key(), static_cast<size_t>(it.value().size_bytes));
    }

    m_modelData = data;
    m_modelPath = modelPath;
    m_tensorOffsets = offsets;
    m_tensorSizes = sizes;
    ++m_modelGeneration;
    qInfo() << "[GGUFServerHotpatch] Attached model buffer:" << modelPath << "(" << size
            << "bytes," << m_tensorOffsets.size() << "indexed tensors)";
    return m_modelData.data();
}

PatchResult GGUFServerHotpatch::detachFromModelMemory()
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty() && m_modelPath.isEmpty())
        return PatchResult::error(8000, "No model is attached");
    m_modelData.clear();
    m_modelData.squeeze();
    m_modelPath.clear();
    m_tensorOffsets.clear();
    m_tensorSizes.clear();
    m_tensorDependencies.clear();
    m_lockedRegions.clear();
    m_temporaryRegions.clear();
    ++m_modelGeneration;
    qInfo() << "[GGUFServerHotpatch] Detached from model memory";
    return PatchResult::ok("Detached successfully");
}

QByteArray GGUFServerHotpatch::readModelMemory(size_t offset, size_t size) const
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty() || offset >= (size_t)m_modelData.size()) {
        qWarning() << "[GGUFServerHotpatch] readModelMemory out of bounds";
        return QByteArray();
    }
    
    size_t readSize = std::min(size, (size_t)m_modelData.size() - offset);
    return m_modelData.mid(offset, readSize);
}

PatchResult GGUFServerHotpatch::writeModelMemory(size_t offset, const QByteArray& data)
{
    QMutexLocker locker(&m_mutex);
    const size_t length = static_cast<size_t>(data.size());
    if (m_modelData.isEmpty() || offset > static_cast<size_t>(m_modelData.size()) ||
        length > static_cast<size_t>(m_modelData.size()) - offset) {
        return PatchResult::error(8001, "Write out of bounds");
    }
    if (length != 0) {
        const size_t writeEnd = offset + length;
        for (const auto& region : m_lockedRegions) {
            const size_t regionEnd = region.first + region.second;
            if (offset < regionEnd && region.first < writeEnd)
                return PatchResult::error(8019, "Write intersects a locked model memory region");
        }
        for (const auto& region : m_temporaryRegions) {
            const size_t regionEnd = region.first + region.second;
            if (offset < regionEnd && region.first < writeEnd)
                return PatchResult::error(8021, "Write intersects an active temporary patch");
        }
        std::memcpy(m_modelData.data() + offset, data.constData(), length);
    }
    m_stats.bytesPatched += static_cast<qint64>(length);
    if (!data.isEmpty()) m_stats.patchesApplied++;
    return PatchResult::ok("Model memory write completed", static_cast<qint64>(length));
}

PatchResult GGUFServerHotpatch::modifyWeight(const QString& tensorName, size_t indexOffset, const QByteArray& newValue)
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty()) return PatchResult::error(8002, "No model is attached");
    if (!m_tensorOffsets.contains(tensorName) || !m_tensorSizes.contains(tensorName))
        return PatchResult::error(8005, "Unknown tensor: " + tensorName);
    const size_t base = m_tensorOffsets.value(tensorName);
    const size_t extent = m_tensorSizes.value(tensorName);
    const size_t length = static_cast<size_t>(newValue.size());
    if (indexOffset > extent || length > extent - indexOffset)
        return PatchResult::error(8006, "Weight write exceeds tensor bounds");
    if (base > static_cast<size_t>(m_modelData.size()) ||
        extent > static_cast<size_t>(m_modelData.size()) - base)
        return PatchResult::error(8007, "Indexed tensor range exceeds model bounds");
    const size_t absolute = base + indexOffset;
    if (length != 0) {
        const size_t writeEnd = absolute + length;
        for (const auto& region : m_lockedRegions) {
            const size_t regionEnd = region.first + region.second;
            if (absolute < regionEnd && region.first < writeEnd)
                return PatchResult::error(8019, "Weight write intersects a locked model memory region");
        }
        for (const auto& region : m_temporaryRegions) {
            const size_t regionEnd = region.first + region.second;
            if (absolute < regionEnd && region.first < writeEnd)
                return PatchResult::error(8021, "Weight write intersects an active temporary patch");
        }
        std::memcpy(m_modelData.data() + absolute, newValue.constData(), length);
    }
    m_stats.bytesPatched += static_cast<qint64>(length);
    if (!newValue.isEmpty()) m_stats.patchesApplied++;
    qInfo() << "[GGUFServerHotpatch] Modified weight for tensor:" << tensorName << "at offset:" << indexOffset;
    return PatchResult::ok("Weight modification completed", static_cast<qint64>(length));
}

PatchResult GGUFServerHotpatch::modifyWeightsBatch(const QHash<QString, QHash<size_t, QByteArray>>& modifications)
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty()) return PatchResult::error(8002, "No model is attached");

    struct PendingWrite { size_t absolute; QByteArray data; };
    QVector<PendingWrite> writes;
    quint64 totalBytes = 0;
    for (auto tensorIt = modifications.constBegin(); tensorIt != modifications.constEnd(); ++tensorIt) {
        if (!m_tensorOffsets.contains(tensorIt.key()) || !m_tensorSizes.contains(tensorIt.key()))
            return PatchResult::error(8005, "Unknown tensor: " + tensorIt.key());
        const size_t base = m_tensorOffsets.value(tensorIt.key());
        const size_t extent = m_tensorSizes.value(tensorIt.key());
        if (base > static_cast<size_t>(m_modelData.size()) ||
            extent > static_cast<size_t>(m_modelData.size()) - base)
            return PatchResult::error(8007, "Indexed tensor range exceeds model bounds");
        for (auto writeIt = tensorIt.value().constBegin(); writeIt != tensorIt.value().constEnd(); ++writeIt) {
            const size_t offset = writeIt.key();
            const size_t length = static_cast<size_t>(writeIt.value().size());
            if (offset > extent || length > extent - offset)
                return PatchResult::error(8006, "Batch weight write exceeds tensor bounds");
            if (totalBytes > std::numeric_limits<quint64>::max() - length)
                return PatchResult::error(8004, "Batch weight byte count overflow");
            totalBytes += length;
            const size_t absolute = base + offset;
            if (length != 0) {
                const size_t writeEnd = absolute + length;
                for (const auto& region : m_lockedRegions) {
                    const size_t regionEnd = region.first + region.second;
                    if (absolute < regionEnd && region.first < writeEnd)
                        return PatchResult::error(8019, "Batch weight write intersects a locked model memory region");
                }
            }
            writes.push_back({absolute, writeIt.value()});
        }
    }

    std::sort(writes.begin(), writes.end(), [](const PendingWrite& a, const PendingWrite& b) {
        return a.absolute < b.absolute;
    });
    for (int i = 1; i < writes.size(); ++i) {
        const size_t previousLength = static_cast<size_t>(writes[i - 1].data.size());
        const size_t previousEnd = writes[i - 1].absolute + previousLength;
        if (previousLength != 0 && !writes[i].data.isEmpty() && writes[i].absolute < previousEnd)
            return PatchResult::error(8015, "Batch weight writes overlap");
    }

    quint64 appliedCount = 0;
    for (const auto& write : writes) {
        if (!write.data.isEmpty()) {
            std::memcpy(m_modelData.data() + write.absolute, write.data.constData(), static_cast<size_t>(write.data.size()));
            ++appliedCount;
        }
    }
    m_stats.bytesPatched += static_cast<qint64>(totalBytes);
    m_stats.patchesApplied += appliedCount;
    qInfo() << "[GGUFServerHotpatch] Applied batch modifications:" << writes.size();
    return PatchResult::ok("Batch weight modifications completed", static_cast<qint64>(totalBytes));
}

PatchResult GGUFServerHotpatch::injectTemporaryData(size_t offset, const QByteArray& data, int durationMs)
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty()) return PatchResult::error(8002, "No model is attached");
    if (durationMs <= 0) return PatchResult::error(8013, "Temporary patch duration must be positive");
    const size_t length = static_cast<size_t>(data.size());
    const size_t modelSize = static_cast<size_t>(m_modelData.size());
    if (offset > modelSize || length > modelSize - offset)
        return PatchResult::error(8003, "Temporary patch range is out of bounds");
    if (data.isEmpty()) return PatchResult::ok("Temporary patch contains no data");
    const size_t patchEnd = offset + length;
    for (const auto& region : m_lockedRegions) {
        const size_t regionEnd = region.first + region.second;
        if (offset < regionEnd && region.first < patchEnd)
            return PatchResult::error(8019, "Temporary patch intersects a locked model memory region");
    }
    for (const auto& region : m_temporaryRegions) {
        const size_t regionEnd = region.first + region.second;
        if (offset < regionEnd && region.first < patchEnd)
            return PatchResult::error(8020, "Temporary patch overlaps an active temporary patch");
    }
    const QByteArray original(m_modelData.constData() + offset, data.size());
    const quint64 generation = m_modelGeneration;
    m_temporaryRegions.push_back(qMakePair(offset, length));
    std::memcpy(m_modelData.data() + offset, data.constData(), length);
    m_stats.bytesPatched += static_cast<qint64>(length);
    m_stats.patchesApplied++;
    QTimer::singleShot(durationMs, this, [this, offset, original, generation]() {
        QMutexLocker rollbackLocker(&m_mutex);
        if (generation != m_modelGeneration) return;
        const size_t rollbackSize = static_cast<size_t>(original.size());
        const size_t modelSizeNow = static_cast<size_t>(m_modelData.size());
        if (offset <= modelSizeNow && rollbackSize <= modelSizeNow - offset)
            std::memcpy(m_modelData.data() + offset, original.constData(), rollbackSize);
        for (int i = 0; i < m_temporaryRegions.size(); ++i) {
            if (m_temporaryRegions[i].first == offset && m_temporaryRegions[i].second == rollbackSize) {
                m_temporaryRegions.removeAt(i);
                break;
            }
        }
    });
    qInfo() << "[GGUFServerHotpatch] Injected temporary data at offset:" << offset << "duration:" << durationMs << "ms";
    return PatchResult::ok("Temporary data injection completed", static_cast<qint64>(length));
}

QByteArray GGUFServerHotpatch::extractTensorWeights(const QString& tensorName, size_t offset, size_t size) const
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty() || !m_tensorOffsets.contains(tensorName) || !m_tensorSizes.contains(tensorName)) return {};
    const size_t base = m_tensorOffsets.value(tensorName);
    const size_t extent = m_tensorSizes.value(tensorName);
    if (base > static_cast<size_t>(m_modelData.size()) ||
        extent > static_cast<size_t>(m_modelData.size()) - base || offset > extent) return {};
    const size_t absolute = base + offset;
    const size_t readSize = std::min(size, extent - offset);
    if (readSize > static_cast<size_t>(std::numeric_limits<int>::max())) return {};
    qInfo() << "[GGUFServerHotpatch] Extracted weights from tensor:" << tensorName
            << "offset:" << offset << "bytes:" << readSize;
    return QByteArray(m_modelData.constData() + absolute, static_cast<int>(readSize));
}

PatchResult GGUFServerHotpatch::transformTensorWeights(const QString& tensorName,
                                                       std::function<QByteArray(const QByteArray&)> transform)
{
    QMutexLocker locker(&m_mutex);
    if (!transform) return PatchResult::error(8008, "Tensor transform is empty");
    if (m_modelData.isEmpty()) return PatchResult::error(8002, "No model is attached");
    if (!m_tensorOffsets.contains(tensorName) || !m_tensorSizes.contains(tensorName))
        return PatchResult::error(8005, "Unknown tensor: " + tensorName);
    const size_t base = m_tensorOffsets.value(tensorName);
    const size_t extent = m_tensorSizes.value(tensorName);
    if (base > static_cast<size_t>(m_modelData.size()) || extent > static_cast<size_t>(m_modelData.size()) - base ||
        extent > static_cast<size_t>(std::numeric_limits<int>::max()))
        return PatchResult::error(8007, "Indexed tensor range exceeds addressable model bounds");
    if (extent != 0) {
        const size_t tensorEnd = base + extent;
        for (const auto& region : m_lockedRegions) {
            const size_t regionEnd = region.first + region.second;
            if (base < regionEnd && region.first < tensorEnd)
                return PatchResult::error(8019, "Tensor transform intersects a locked model memory region");
        }
    }
    const QByteArray original(m_modelData.constData() + base, static_cast<int>(extent));
    const QByteArray transformed = transform(original);
    if (static_cast<size_t>(transformed.size()) != extent)
        return PatchResult::error(8009, "Tensor transform must preserve byte extent");
    quint64 changedBytes = 0;
    for (size_t i = 0; i < extent; ++i)
        if (original.at(static_cast<int>(i)) != transformed.at(static_cast<int>(i))) ++changedBytes;
    if (changedBytes == 0)
        return PatchResult::ok("Tensor transformation produced no changes");

    std::memcpy(m_modelData.data() + base, transformed.constData(), extent);
    m_stats.bytesPatched += changedBytes;
    m_stats.patchesApplied++;
    qInfo() << "[GGUFServerHotpatch] Transformed tensor weights:" << tensorName
            << "changed bytes:" << changedBytes;
    return PatchResult::ok("Tensor transformation completed", static_cast<qint64>(changedBytes));
}

PatchResult GGUFServerHotpatch::cloneTensor(const QString& sourceTensor, const QString& destTensor)
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty()) return PatchResult::error(8002, "No model is attached");
    if (!m_tensorOffsets.contains(sourceTensor) || !m_tensorOffsets.contains(destTensor) ||
        !m_tensorSizes.contains(sourceTensor) || !m_tensorSizes.contains(destTensor))
        return PatchResult::error(8005, "Unknown source or destination tensor");
    const size_t sourceSize = m_tensorSizes.value(sourceTensor);
    const size_t destSize = m_tensorSizes.value(destTensor);
    if (sourceSize != destSize) return PatchResult::error(8011, "Tensor clone requires equal byte extents");
    if (sourceSize > static_cast<size_t>(std::numeric_limits<int>::max()))
        return PatchResult::error(8012, "Tensor extent exceeds QByteArray addressability");
    const size_t sourceOffset = m_tensorOffsets.value(sourceTensor);
    const size_t destOffset = m_tensorOffsets.value(destTensor);
    const size_t modelSize = static_cast<size_t>(m_modelData.size());
    if (sourceOffset > modelSize || sourceSize > modelSize - sourceOffset ||
        destOffset > modelSize || destSize > modelSize - destOffset)
        return PatchResult::error(8007, "Indexed tensor range exceeds model bounds");
    if (sourceOffset == destOffset || sourceSize == 0) return PatchResult::ok("Tensor destination already matches source storage");
    const size_t destEnd = destOffset + destSize;
    for (const auto& region : m_lockedRegions) {
        const size_t regionEnd = region.first + region.second;
        if (destOffset < regionEnd && region.first < destEnd)
            return PatchResult::error(8019, "Tensor clone destination intersects a locked model memory region");
    }
    const QByteArray source(m_modelData.constData() + sourceOffset, static_cast<int>(sourceSize));
    std::memcpy(m_modelData.data() + destOffset, source.constData(), sourceSize);
    m_stats.bytesPatched += static_cast<qint64>(sourceSize);
    m_stats.patchesApplied++;
    qInfo() << "[GGUFServerHotpatch] Cloned tensor from" << sourceTensor << "to" << destTensor;
    return PatchResult::ok("Tensor cloned successfully", static_cast<qint64>(sourceSize));
}

PatchResult GGUFServerHotpatch::swapTensors(const QString& tensor1, const QString& tensor2)
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty()) return PatchResult::error(8002, "No model is attached");
    if (!m_tensorOffsets.contains(tensor1) || !m_tensorOffsets.contains(tensor2) ||
        !m_tensorSizes.contains(tensor1) || !m_tensorSizes.contains(tensor2))
        return PatchResult::error(8005, "Unknown tensor in swap");
    const size_t size1 = m_tensorSizes.value(tensor1);
    const size_t size2 = m_tensorSizes.value(tensor2);
    if (size1 != size2) return PatchResult::error(8011, "Tensor swap requires equal byte extents");
    if (size1 > static_cast<size_t>(std::numeric_limits<int>::max()))
        return PatchResult::error(8012, "Tensor extent exceeds QByteArray addressability");
    const size_t off1 = m_tensorOffsets.value(tensor1);
    const size_t off2 = m_tensorOffsets.value(tensor2);
    const size_t modelSize = static_cast<size_t>(m_modelData.size());
    if (off1 > modelSize || size1 > modelSize - off1 || off2 > modelSize || size2 > modelSize - off2)
        return PatchResult::error(8007, "Indexed tensor range exceeds model bounds");
    if (off1 == off2 || size1 == 0) return PatchResult::ok("Tensors already share identical storage");
    const size_t end1 = off1 + size1;
    const size_t end2 = off2 + size2;
    for (const auto& region : m_lockedRegions) {
        const size_t regionEnd = region.first + region.second;
        if ((off1 < regionEnd && region.first < end1) ||
            (off2 < regionEnd && region.first < end2))
            return PatchResult::error(8019, "Tensor swap intersects a locked model memory region");
    }
    const QByteArray first(m_modelData.constData() + off1, static_cast<int>(size1));
    const QByteArray second(m_modelData.constData() + off2, static_cast<int>(size2));
    std::memcpy(m_modelData.data() + off1, second.constData(), size1);
    std::memcpy(m_modelData.data() + off2, first.constData(), size1);
    m_stats.bytesPatched += static_cast<qint64>(size1) * 2;
    m_stats.patchesApplied += 2;
    qInfo() << "[GGUFServerHotpatch] Swapped tensors:" << tensor1 << "and" << tensor2;
    return PatchResult::ok("Tensors swapped successfully", static_cast<qint64>(size1) * 2);
}

PatchResult GGUFServerHotpatch::applyMemoryPatch(const QHash<size_t, QByteArray>& patches)
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty()) return PatchResult::error(8002, "No model is attached");

    quint64 totalBytes = 0;
    QVector<QPair<size_t, size_t>> ranges;
    ranges.reserve(patches.size());
    for (auto it = patches.constBegin(); it != patches.constEnd(); ++it) {
        const size_t offset = it.key();
        const size_t length = static_cast<size_t>(it.value().size());
        if (offset > static_cast<size_t>(m_modelData.size()) ||
            length > static_cast<size_t>(m_modelData.size()) - offset)
            return PatchResult::error(8003, "Memory patch range is out of bounds");
        if (totalBytes > std::numeric_limits<quint64>::max() - length)
            return PatchResult::error(8004, "Memory patch byte count overflow");
        totalBytes += length;
        if (length != 0) {
            const size_t patchEnd = offset + length;
            for (const auto& region : m_lockedRegions) {
                const size_t regionEnd = region.first + region.second;
                if (offset < regionEnd && region.first < patchEnd)
                    return PatchResult::error(8019, "Memory patch intersects a locked model memory region");
            }
            for (const auto& region : m_temporaryRegions) {
                const size_t regionEnd = region.first + region.second;
                if (offset < regionEnd && region.first < patchEnd)
                    return PatchResult::error(8021, "Memory patch intersects an active temporary patch");
            }
            ranges.push_back(qMakePair(offset, length));
        }
    }

    std::sort(ranges.begin(), ranges.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    for (int i = 1; i < ranges.size(); ++i) {
        const size_t previousEnd = ranges[i - 1].first + ranges[i - 1].second;
        if (ranges[i].first < previousEnd)
            return PatchResult::error(8015, "Memory patch ranges overlap");
    }

    quint64 appliedCount = 0;
    for (auto it = patches.constBegin(); it != patches.constEnd(); ++it) {
        if (!it.value().isEmpty()) {
            std::memcpy(m_modelData.data() + it.key(), it.value().constData(), static_cast<size_t>(it.value().size()));
            ++appliedCount;
        }
    }
    m_stats.bytesPatched += static_cast<qint64>(totalBytes);
    m_stats.patchesApplied += appliedCount;
    qInfo() << "[GGUFServerHotpatch] Applied memory patches:" << appliedCount << "(" << totalBytes << "bytes)";
    return PatchResult::ok("Memory patches applied successfully", static_cast<qint64>(totalBytes));
}

qint64 GGUFServerHotpatch::searchModelMemory(size_t startOffset, const QByteArray& pattern) const
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty() || pattern.isEmpty() || startOffset >= (size_t)m_modelData.size()) {
        return -1;
    }
    
    const char* found = std::search(m_modelData.constData() + startOffset, m_modelData.constData() + m_modelData.size(),
                                    pattern.constData(), pattern.constData() + pattern.size());
    
    if (found != m_modelData.constData() + m_modelData.size()) {
        return std::distance(m_modelData.constData(), found);
    }
    
    return -1;
}

void* GGUFServerHotpatch::getModelMemoryPointer(size_t offset)
{
    QMutexLocker locker(&m_mutex);
    if (m_modelData.isEmpty() || offset >= (size_t)m_modelData.size()) {
        return nullptr;
    }
    return (void*)(m_modelData.data() + offset);
}

PatchResult GGUFServerHotpatch::lockMemoryRegion(size_t offset, size_t size)
{
    QMutexLocker locker(&m_mutex);
    const size_t modelSize = static_cast<size_t>(m_modelData.size());
    if (m_modelData.isEmpty() || size == 0 || offset > modelSize || size > modelSize - offset)
        return PatchResult::error(8016, "Memory lock range is invalid");
    for (const auto& region : m_lockedRegions) {
        const size_t regionEnd = region.first + region.second;
        const size_t requestedEnd = offset + size;
        if (offset < regionEnd && region.first < requestedEnd)
            return PatchResult::error(8017, "Memory lock overlaps an existing protected region");
    }
    m_lockedRegions.push_back(qMakePair(offset, size));
    qInfo() << "[GGUFServerHotpatch] Locked memory region at offset:" << offset << "size:" << size;
    return PatchResult::ok("Memory region locked", static_cast<qint64>(size));
}

PatchResult GGUFServerHotpatch::unlockMemoryRegion(size_t offset, size_t size)
{
    QMutexLocker locker(&m_mutex);
    for (int i = 0; i < m_lockedRegions.size(); ++i) {
        if (m_lockedRegions[i].first == offset && m_lockedRegions[i].second == size) {
            m_lockedRegions.removeAt(i);
            qInfo() << "[GGUFServerHotpatch] Unlocked memory region at offset:" << offset << "size:" << size;
            return PatchResult::ok("Memory region unlocked", static_cast<qint64>(size));
        }
    }
    return PatchResult::error(8018, "Memory region is not locked with the requested extent");
}

bool GGUFServerHotpatch::hasTensorDependency(const QString& tensorName, const QString& dependencyName) const
{
    QMutexLocker locker(&m_mutex);
    
    if (!m_tensorDependencies.contains(tensorName)) {
        return false;
    }
    
    const auto& dependencies = m_tensorDependencies[tensorName];
    return dependencies.contains(dependencyName);
}

QStringList GGUFServerHotpatch::getTensorDependencies(const QString& tensorName) const
{
    QMutexLocker locker(&m_mutex);
    return m_tensorDependencies.value(tensorName, QStringList());
}

PatchResult GGUFServerHotpatch::patchVocabularyEntry(int tokenId, const QString& newToken)
{
    QMutexLocker locker(&m_mutex);
    if (tokenId < 0 || newToken.isEmpty())
        return PatchResult::error(8010, "Invalid token ID or empty token string");
    if (m_modelData.isEmpty())
        return PatchResult::error(8002, "No model is attached");

    // Vocabulary strings live in GGUF metadata, not tensor storage. In-place replacement
    // is only safe when the metadata parser provides the exact entry offset and encoded
    // byte extent. This class currently indexes tensor payloads only.
    return PatchResult::error(
        8014,
        QString("Vocabulary patch unavailable for token %1: metadata entry offsets are not indexed").arg(tokenId));
}

