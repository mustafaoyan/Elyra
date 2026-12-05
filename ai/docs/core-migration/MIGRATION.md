# Elyra Engine migration map

| Eski alan | Hedef alan | Durum |
| --- | --- | --- |
| `elyra-engine/src/elyra/analyzer` | `core/src/elyra_core/analyzer` | Bekliyor |
| `elyra-engine/src/elyra/scoring` | `core/src/elyra_core/scoring` | Bekliyor |
| `elyra-engine/src/elyra/config` | `core/src/elyra_core/config` | Bekliyor |
| `elyra-engine/src/elyra/audit` | `core/src/elyra_core/audit` | Bekliyor |
| `elyra-engine/src/elyra/response` | `core/src/elyra_core/response` | Bekliyor |
| `elyra-engine/src/elyra/ai` | `ai/src/elyra_ai/runtime` | Köprü hazır |
| `elyra-engine/src/elyra/monitor/ebpf` | `linux/src/elyra_linux/ebpf` | Bekliyor |
| `elyra-engine/src/elyra/monitor/fanotify` | `linux/src/elyra_linux/fanotify` | Bekliyor |
| `elyra-engine/src/elyra/monitor/windows` | `windows/src/elyra_windows/monitor` | Bekliyor |

## Güvenlik kuralı

Her satır taşınmadan önce import testi, ilgili birim testleri ve paketleme
workflow’u çalıştırılmalıdır. Başarısız taşımada eski yol geri alınır.
