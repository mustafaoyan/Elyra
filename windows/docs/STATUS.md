# Elyra Windows Durum Dosyası

**Durum:** Geliştirme donduruldu. AI katmanına geçiş için referans noktası.
**Son güncelleme:** 2026-12-05

## Tamamlananlar

- Windows statik analiz pipeline temeli.
- ReadDirectoryChangesW tabanlı dosya olayları.
- Ortak analiz motoruyla Windows olaylarının işlenmesi.
- Neon/cyberpunk masaüstü arayüzü.
- Ortak Elyra uygulama simgesi.
- PyInstaller ve Inno Setup tabanlı Windows installer.
- `ELYRA-AI-Setup-1.1.1-x64.exe` GitHub Releases üzerinde yayımlandı.
- GitHub Releases tabanlı sürüm kontrolü ve güncelleme indirme akışı.

## Doğrulama durumu

- Windows statik ve kullanıcı alanı testleri mevcut.
- Windows native entegrasyon testleri Linux CI üzerinde skip edilir.
- Installer release dosyası yayımlanmış ve public indirme bağlantısı doğrulanmıştır.

## Dondurulan işler

- ETW tabanlı gerçek zamanlı izleme.
- Minifilter/kernel seviyesinde koruma.
- Windows performans ve servis kurulumu iyileştirmeleri.

## Geri dönüldüğünde yapılacaklar

1. ETW veya Minifilter sağlayıcısını seç ve prototiple.
2. Native Windows olay testlerini gerçek Windows makinede çalıştır.
3. Windows olaylarını ortak AI olay şemasına dönüştür.
4. Güncelleme akışını eski sürümden yeni installer’a uçtan uca test et.
5. İmzalı üretim installer sürecini ekle.

## AI sonrası ortak motor planı

Windows geliştirmesi, AI çalışma alanı tamamlanana kadar dondurulmuştur. AI
kilometre taşları tamamlandığında Windows, Linux’tan ayrı bir skor motoru
kullanmayacak; ortak `core` sözleşmelerini ve AI olay protokolünü kullanacaktır.

### Kurulacak ortak katmanlar

- Platform bağımsız `SecurityEvent` olay şeması.
- Dosya, süreç ve imza kanıtlarının ortak modelleri.
- Ortak risk skoru, severity ve `INCONCLUSIVE` durumları.
- AI’ye gönderilecek sınırlı, yerel ve açıklanabilir olay paketi.
- AI önerisi ile Windows enforcement kararını birbirinden ayıran response
  sözleşmesi.

### Windows yeniden başlatma sırası

1. AI sözleşmelerini `core` altında sabitle.
2. ReadDirectoryChangesW olaylarını ortak `SecurityEvent` formatına dönüştür.
3. ETW veya Minifilter sağlayıcısını seç ve adapter olarak ekle.
4. Windows olaylarını AI runtime’a bağla.
5. İmza doğrulama, izin ve süreç kanıtlarını ortak evidence formatına taşı.
6. Gerçek Windows makinede native, installer ve güncelleme testlerini çalıştır.

### Yeniden başlama koşulu

- AI olay ve karar şeması sürümlenmiş olmalı.
- Ortak core ve Windows adapter testleri geçmeli.
- ETW/Minifilter yoksa sistem bunu açıkça `MONITOR_ONLY` bildirmeli.
- AI önerisi tek başına dosya silmemeli veya süreç sonlandırmamalı.
- Hiçbir telemetri buluta veya uzak log sistemine gönderilmemeli.

## Ana kod konumları

- `ai/src/elyra_ai/runtime/assistant_gui.py`
- `.github/archived/elyra-engine/src/elyra/monitor/windows/`
- `.github/archived/elyra-engine/packaging/windows/`
- `.github/archived/elyra-engine/tests/integration/test_windows_static_pipeline_native.py`
- `.github/workflows/linux-release.yml`
