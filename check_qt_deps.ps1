$headers = @(
    'F:\rawrxd\include\checkpoint_manager.h',
    'F:\rawrxd\include\ci_cd_settings.h',
    'F:\rawrxd\include\enterprise_license.h',
    'F:\rawrxd\include\feature_flags_runtime.h',
    'F:\rawrxd\include\interpretability_panel.h',
    'F:\rawrxd\include\license_enforcement.h',
    'F:\rawrxd\include\model_registry.h',
    'F:\rawrxd\include\multi_file_search.h'
)

foreach ($h in $headers) {
    $content = Get-Content $h -Raw
    if ($content -match 'QString|QWidget|QObject|QVariant|QMap|QVector|QList|QHash|QSignal|QSlot|Q_PROPERTY|#include <Q') {
        Write-Host "QT DEPENDENT: $h" -ForegroundColor Red
    } else {
        Write-Host "CLEAN: $h" -ForegroundColor Green
    }
}