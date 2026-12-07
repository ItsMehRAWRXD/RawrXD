#include "StreamingGGUFLoader.hpp"
#include <QDebug>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QFileInfo>
#include <algorithm>
#include <limits>
#include <cstring>
#include <functional>

StreamingGGUFLoader::StreamingGGUFLoader(QObject* parent)
    : QObject(parent) {
    
    QJsonObject logEntry;
    logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    logEntry["level"] = "INFO";
    logEntry["component"] = "StreamingGGUFLoader";
    logEntry["event"] = "initialized";
    
    qInfo().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
}

StreamingGGUFLoader::~StreamingGGUFLoader() {
    Close();
    
    QJsonObject logEntry;
    logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    logEntry["level"] = "INFO";
    logEntry["component"] = "StreamingGGUFLoader";
    logEntry["event"] = "destroyed";
    logEntry["total_zones_loaded"] = (qint64)m_metrics.total_zones_loaded;
    logEntry["total_tensors_accessed"] = (qint64)m_metrics.total_tensors_accessed;
    
    qInfo().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
}

bool StreamingGGUFLoader::Open(const QString& filePath) {
    QElapsedTimer timer;
    timer.start();
    
    m_file.setFileName(filePath);
    if (!m_file.open(QIODevice::ReadOnly | QIODevice::Unbuffered)) {
        QJsonObject logEntry;
        logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
        logEntry["level"] = "ERROR";
        logEntry["component"] = "StreamingGGUFLoader";
        logEntry["event"] = "open_failed";
        logEntry["file_path"] = filePath;
        logEntry["error"] = m_file.errorString();
        
        qCritical().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
        emit ErrorOccurred(QString("Failed to open: %1").arg(m_file.errorString()));
        return false;
    }
    
    m_totalSize = m_file.size();
    m_modelName = QFileInfo(filePath).baseName();
    
    qint64 open_time_ms = timer.elapsed();
    
    QJsonObject logEntry;
    logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    logEntry["level"] = "INFO";
    logEntry["component"] = "StreamingGGUFLoader";
    logEntry["event"] = "file_opened";
    logEntry["file_path"] = filePath;
    logEntry["model_name"] = m_modelName;
    logEntry["file_size_bytes"] = m_totalSize;
    logEntry["file_size_mb"] = m_totalSize / (1024.0 * 1024.0);
    logEntry["open_time_ms"] = open_time_ms;
    
    qInfo().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
    
    return true;
}

bool StreamingGGUFLoader::BuildTensorIndex() {
    QElapsedTimer timer; timer.start();
    if (!m_file.isOpen() || m_totalSize < 24) { emit ErrorOccurred("GGUF file is not open or is too small"); return false; }
    m_tensorIndex.clear();

    auto readU32=[this](quint32&v){ QByteArray b=m_file.read(4); if(b.size()!=4)return false; const uchar*p=(const uchar*)b.constData(); v=quint32(p[0])|(quint32(p[1])<<8)|(quint32(p[2])<<16)|(quint32(p[3])<<24); return true; };
    auto readU64=[this](quint64&v){ QByteArray b=m_file.read(8); if(b.size()!=8)return false; v=0; for(int i=0;i<8;++i)v|=quint64((uchar)b[i])<<(8*i); return true; };
    auto readString=[this,&readU64](QString&o){ quint64 n=0; if(!readU64(n)||n>64ull*1024*1024||m_file.pos()<0||n>quint64(m_totalSize-m_file.pos()))return false; QByteArray b=m_file.read((qint64)n); if(quint64(b.size())!=n)return false; o=QString::fromUtf8(b); return true; };
    std::function<bool(quint32)> skip;
    skip=[this,&readU32,&readU64,&readString,&skip](quint32 t)->bool{
        if(t<=7){static const int w[]={1,1,2,2,4,4,4,1}; return m_file.read(w[t]).size()==w[t];}
        if(t==8){QString x;return readString(x);}
        if(t==9){quint32 e=0;quint64 n=0;if(!readU32(e)||!readU64(n)||n>10000000ull)return false;for(quint64 i=0;i<n;++i)if(!skip(e))return false;return true;}
        if(t>=10&&t<=12)return m_file.read(8).size()==8;
        return false;
    };

    if(!m_file.seek(0))return false; quint32 magic=0,ver=0;quint64 nt=0,nkv=0;
    if(!readU32(magic)||!readU32(ver)||!readU64(nt)||!readU64(nkv)||magic!=0x46554747u||ver<2||ver>3||nt>10000000ull||nkv>1000000ull){emit ErrorOccurred("Invalid or unsupported GGUF header");return false;}
    quint64 align=32;
    for(quint64 i=0;i<nkv;++i){QString k;quint32 t=0;if(!readString(k)||!readU32(t))return false;
        if(k=="general.alignment"&&t==4){quint32 v=0;if(!readU32(v)||!v||(v&(v-1))||v>4096)return false;align=v;}
        else if(k=="general.alignment"&&t==10){quint64 v=0;if(!readU64(v)||!v||(v&(v-1))||v>4096)return false;align=v;}
        else if(!skip(t)){emit ErrorOccurred(QString("Unsupported GGUF metadata type %1").arg(t));return false;}
    }
    struct P{TensorMetadata m;quint64 rel=0;}; std::vector<P> ps;ps.reserve((size_t)nt);
    for(quint64 i=0;i<nt;++i){P p;quint32 nd=0;if(!readString(p.m.name)||!readU32(nd)||!nd||nd>16)return false;quint64 elems=1;
        for(quint32 d=0;d<nd;++d){quint64 x=0;if(!readU64(x)||!x||elems>std::numeric_limits<quint64>::max()/x)return false;elems*=x;}
        if(!readU32(p.m.ggml_type)||!readU64(p.rel))return false;p.m.ndims=nd;
        auto bs=[elems](quint64 n,quint64 z){quint64 c=(elems+n-1)/n;return c>std::numeric_limits<quint64>::max()/z?0:c*z;};
        switch(p.m.ggml_type){case 0:p.m.size_bytes=elems*4;break;case 1:p.m.size_bytes=elems*2;break;case 2:p.m.size_bytes=bs(32,18);break;case 3:p.m.size_bytes=bs(32,20);break;case 6:p.m.size_bytes=bs(32,22);break;case 7:p.m.size_bytes=bs(32,24);break;case 8:p.m.size_bytes=bs(32,34);break;case 10:p.m.size_bytes=bs(256,84);break;case 11:p.m.size_bytes=bs(256,110);break;case 12:p.m.size_bytes=bs(256,144);break;case 13:p.m.size_bytes=bs(256,176);break;case 14:p.m.size_bytes=bs(256,210);break;case 15:p.m.size_bytes=bs(256,292);break;default:emit ErrorOccurred(QString("Unsupported GGML tensor type %1").arg(p.m.ggml_type));return false;} if(!p.m.size_bytes)return false;ps.push_back(std::move(p));}
    quint64 end=(quint64)m_file.pos();if(end>std::numeric_limits<quint64>::max()-(align-1))return false;quint64 data=(end+align-1)&~(align-1);if(data>quint64(m_totalSize))return false;
    for(auto&p:ps){if(p.rel>quint64(m_totalSize)-data||p.m.size_bytes>quint64(m_totalSize)-data-p.rel)return false;p.m.absolute_offset=data+p.rel;
        QString n=p.m.name;int bp=n.indexOf("blk.");if(n.contains("token_embd")||n.contains("embedding"))p.m.zone_id="embedding";else if(n.contains("output")||n.contains("lm_head"))p.m.zone_id="output_head";else if(bp>=0){bool ok=false;int l=n.mid(bp+4).section('.',0,0).toInt(&ok);p.m.zone_id=ok?QString("layers_%1").arg(l/8):"misc";}else p.m.zone_id="misc";if(m_tensorIndex.contains(n))return false;m_tensorIndex.insert(n,p.m);}
    qInfo()<<"[StreamingGGUFLoader] indexed"<<m_tensorIndex.size()<<"tensors in"<<timer.elapsed()<<"ms";return m_tensorIndex.size()==static_cast<qsizetype>(nt);
}

void StreamingGGUFLoader::Close() {
    UnloadAll();
    
    if (m_file.isOpen()) {
        m_file.close();
        
        QJsonObject logEntry;
        logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
        logEntry["level"] = "INFO";
        logEntry["component"] = "StreamingGGUFLoader";
        logEntry["event"] = "file_closed";
        logEntry["model_name"] = m_modelName;
        
        qInfo().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
    }
}

bool StreamingGGUFLoader::LoadZone(const QString& zoneName) {
    QElapsedTimer timer;
    timer.start();
    
    if (m_loadedZones.contains(zoneName)) {
        // Zone already loaded, just update access time
        updateZoneAccessTime(zoneName);
        return true;
    }
    
    // Check if we need to evict zones first
    if (m_loadedZones.size() >= m_maxLoadedZones) {
        evictLeastRecentlyUsed();
    }
    
    QJsonObject logEntry;
    logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    logEntry["level"] = "DEBUG";
    logEntry["component"] = "StreamingGGUFLoader";
    logEntry["event"] = "loading_zone";
    logEntry["zone_name"] = zoneName;
    
    qDebug().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
    
    quint64 zoneStart = std::numeric_limits<quint64>::max();
    quint64 zoneEnd = 0;
    for (auto it = m_tensorIndex.constBegin(); it != m_tensorIndex.constEnd(); ++it) {
        if (it.value().zone_id != zoneName) continue;
        const quint64 start = it.value().absolute_offset;
        if (it.value().size_bytes > std::numeric_limits<quint64>::max() - start) {
            emit ErrorOccurred("Tensor range overflow in zone " + zoneName);
            return false;
        }
        zoneStart = std::min(zoneStart, start);
        zoneEnd = std::max(zoneEnd, start + it.value().size_bytes);
    }
    if (zoneStart == std::numeric_limits<quint64>::max() || zoneEnd <= zoneStart ||
        zoneEnd > static_cast<quint64>(m_totalSize)) {
        emit ErrorOccurred("Invalid or empty tensor zone: " + zoneName);
        return false;
    }

    ZoneMemory zone;
    zone.start_offset_in_file = zoneStart;
    zone.size_bytes = zoneEnd - zoneStart;
    zone.last_access_time = std::chrono::system_clock::now();
    zone.access_count = 1;
    
    // Use memory mapping for efficiency
    zone.mapped_data = m_file.map(zone.start_offset_in_file, zone.size_bytes);
    
    if (!zone.mapped_data) {
        QJsonObject errorLog;
        errorLog["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
        errorLog["level"] = "ERROR";
        errorLog["component"] = "StreamingGGUFLoader";
        errorLog["event"] = "zone_map_failed";
        errorLog["zone_name"] = zoneName;
        errorLog["error"] = m_file.errorString();
        
        qCritical().noquote() << QJsonDocument(errorLog).toJson(QJsonDocument::Compact);
        emit ErrorOccurred(QString("Failed to map zone %1: %2").arg(zoneName, m_file.errorString()));
        return false;
    }
    
    m_loadedZones[zoneName] = zone;
    m_metrics.total_zones_loaded++;
    m_metrics.total_bytes_mapped += zone.size_bytes;
    
    double load_time_ms = timer.elapsed();
    
    // Update average load time
    if (m_metrics.total_zones_loaded > 0) {
        m_metrics.avg_zone_load_time_ms = 
            (m_metrics.avg_zone_load_time_ms * (m_metrics.total_zones_loaded - 1) + load_time_ms) / 
            m_metrics.total_zones_loaded;
    }
    
    QJsonObject resultLog;
    resultLog["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    resultLog["level"] = "INFO";
    resultLog["component"] = "StreamingGGUFLoader";
    resultLog["event"] = "zone_loaded";
    resultLog["zone_name"] = zoneName;
    resultLog["zone_size_mb"] = zone.size_bytes / (1024.0 * 1024.0);
    resultLog["load_time_ms"] = load_time_ms;
    resultLog["total_loaded_zones"] = m_loadedZones.size();
    resultLog["total_mapped_mb"] = m_metrics.total_bytes_mapped / (1024.0 * 1024.0);
    
    qInfo().noquote() << QJsonDocument(resultLog).toJson(QJsonDocument::Compact);
    
    emit ZoneLoaded(zoneName, load_time_ms);
    return true;
}

void StreamingGGUFLoader::UnloadZone(const QString& zoneName) {
    if (!m_loadedZones.contains(zoneName)) {
        return;
    }
    
    QElapsedTimer timer;
    timer.start();
    
    ZoneMemory zone = m_loadedZones.take(zoneName);
    
    if (zone.mapped_data) {
        const bool unmapped = m_file.unmap(zone.mapped_data);
        
        if (!unmapped) {
            QJsonObject errorLog;
            errorLog["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
            errorLog["level"] = "WARNING";
            errorLog["component"] = "StreamingGGUFLoader";
            errorLog["event"] = "zone_unmap_failed";
            errorLog["zone_name"] = zoneName;
            
            qWarning().noquote() << QJsonDocument(errorLog).toJson(QJsonDocument::Compact);
        }
        
        m_metrics.total_bytes_mapped -= zone.size_bytes;
    }
    
    m_metrics.total_zones_evicted++;
    
    QJsonObject logEntry;
    logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    logEntry["level"] = "DEBUG";
    logEntry["component"] = "StreamingGGUFLoader";
    logEntry["event"] = "zone_evicted";
    logEntry["zone_name"] = zoneName;
    logEntry["zone_size_mb"] = zone.size_bytes / (1024.0 * 1024.0);
    logEntry["access_count"] = (qint64)zone.access_count;
    logEntry["evict_time_ms"] = timer.elapsed();
    
    qDebug().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
    
    emit ZoneEvicted(zoneName);
}

void StreamingGGUFLoader::UnloadAll() {
    const auto keys = m_loadedZones.keys();
    
    QJsonObject logEntry;
    logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    logEntry["level"] = "INFO";
    logEntry["component"] = "StreamingGGUFLoader";
    logEntry["event"] = "unloading_all_zones";
    logEntry["zone_count"] = keys.size();
    
    qInfo().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
    
    for (const auto& k : keys) {
        UnloadZone(k);
    }
}

void StreamingGGUFLoader::evictLeastRecentlyUsed() {
    if (m_loadedZones.isEmpty()) {
        return;
    }
    
    // Find zone with oldest access time
    QString lruZone;
    auto oldestTime = std::chrono::system_clock::now();
    
    for (auto it = m_loadedZones.begin(); it != m_loadedZones.end(); ++it) {
        if (it.value().last_access_time < oldestTime) {
            oldestTime = it.value().last_access_time;
            lruZone = it.key();
        }
    }
    
    if (!lruZone.isEmpty()) {
        QJsonObject logEntry;
        logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
        logEntry["level"] = "DEBUG";
        logEntry["component"] = "StreamingGGUFLoader";
        logEntry["event"] = "evicting_lru_zone";
        logEntry["zone_name"] = lruZone;
        
        qDebug().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
        
        UnloadZone(lruZone);
    }
}

bool StreamingGGUFLoader::GetTensorData(const QString& tensorName, std::vector<uint8_t>& outData) {
    QElapsedTimer timer;
    timer.start();
    
    if (!m_tensorIndex.contains(tensorName)) {
        QJsonObject logEntry;
        logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
        logEntry["level"] = "WARNING";
        logEntry["component"] = "StreamingGGUFLoader";
        logEntry["event"] = "tensor_not_found";
        logEntry["tensor_name"] = tensorName;
        
        qWarning().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
        
        outData.clear();
        return false;
    }
    
    const TensorMetadata& meta = m_tensorIndex[tensorName];
    
    // Ensure the zone containing this tensor is loaded
    if (!m_loadedZones.contains(meta.zone_id)) {
        if (!LoadZone(meta.zone_id)) {
            outData.clear();
            return false;
        }
    }
    
    // Update zone access time
    updateZoneAccessTime(meta.zone_id);
    
    const ZoneMemory& zone = m_loadedZones[meta.zone_id];
    if (!zone.mapped_data || meta.absolute_offset < zone.start_offset_in_file ||
        meta.size_bytes > zone.size_bytes ||
        meta.absolute_offset - zone.start_offset_in_file > zone.size_bytes - meta.size_bytes) {
        outData.clear();
        emit ErrorOccurred("Tensor range is outside mapped zone: " + tensorName);
        return false;
    }
    const quint64 relativeOffset = meta.absolute_offset - zone.start_offset_in_file;
    outData.resize(static_cast<size_t>(meta.size_bytes));
    if (meta.size_bytes > 0) {
        std::memcpy(outData.data(), zone.mapped_data + relativeOffset,
                    static_cast<size_t>(meta.size_bytes));
    }
    
    m_metrics.total_tensors_accessed++;
    
    QJsonObject logEntry;
    logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    logEntry["level"] = "DEBUG";
    logEntry["component"] = "StreamingGGUFLoader";
    logEntry["event"] = "tensor_accessed";
    logEntry["tensor_name"] = tensorName;
    logEntry["tensor_size_bytes"] = (qint64)meta.size_bytes;
    logEntry["zone_id"] = meta.zone_id;
    logEntry["access_time_ms"] = timer.elapsed();
    
    qDebug().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
    
    emit TensorAccessed(tensorName);
    
    return true;
}

bool StreamingGGUFLoader::HasTensor(const QString& tensorName) const {
    return m_tensorIndex.contains(tensorName);
}

bool StreamingGGUFLoader::GetTensorMetadata(const QString& tensorName, TensorMetadata& outMetadata) const {
    const auto it = m_tensorIndex.constFind(tensorName);
    if (it == m_tensorIndex.constEnd()) return false;
    outMetadata = it.value();
    return true;
}

QString StreamingGGUFLoader::getModelName() const {
    return m_modelName; 
}

qint64 StreamingGGUFLoader::getTotalSize() const { 
    return m_totalSize; 
}

QByteArray StreamingGGUFLoader::readDataFromFile(qint64 offset, qint64 size) {
    if (!m_file.isOpen()) {
        return {};
    }
    
    if (!m_file.seek(offset)) {
        QJsonObject logEntry;
        logEntry["timestamp"] = QDateTime::currentDateTime().toString(Qt::ISODate);
        logEntry["level"] = "ERROR";
        logEntry["component"] = "StreamingGGUFLoader";
        logEntry["event"] = "seek_failed";
        logEntry["offset"] = offset;
        
        qCritical().noquote() << QJsonDocument(logEntry).toJson(QJsonDocument::Compact);
        return {};
    }
    
    return m_file.read(size);
}

void StreamingGGUFLoader::updateZoneAccessTime(const QString& zoneName) {
    if (m_loadedZones.contains(zoneName)) {
        m_loadedZones[zoneName].last_access_time = std::chrono::system_clock::now();
        m_loadedZones[zoneName].access_count++;
    }
}
