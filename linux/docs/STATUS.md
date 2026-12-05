# Elyra Linux Durum Dosyası

**Durum:** Geliştirme donduruldu. AI katmanına geçiş için referans noktası.
**Son güncelleme:** 2026-12-05

## Tamamlananlar

- Ortak analiz motorunun Linux üzerinde çalışması.
- Entropi, statik analiz, skorlamaya dayalı kanıt üretimi.
- Fanotify entegrasyon temeli ve doğrulama testleri.
- eBPF entegrasyon temeli, ortam ve kernel uyumluluk kontrolleri.
- Quarantine, IPC, audit ve response katmanları.
- Debian paketi ve portable Linux bundle üretimi.
- Linux AI Assistant paketi.
- GitHub Actions ile Linux release üretimi.

## Doğrulama durumu

- Kullanıcı alanı ve simülasyon testleri başarılı.
- Kali VirtualBox ortamında nested KVM/eBPF doğrulaması tamamlanamadı.
- `/dev/kvm` mevcut değil ve `kvm_intel`/`kvm_amd` yüklenemiyor.
- Bu durum uygulama kodu hatası olarak değerlendirilmedi. Gerçek kernel doğrulaması fiziksel veya nested virtualization destekli Linux makinede yapılmalı.

## Dondurulan işler

- Yeni fanotify/eBPF özellikleri.
- Kernel uyumluluk otomasyonu.
- Linux gerçek zamanlı koruma performans çalışmaları.

## Geri dönüldüğünde yapılacaklar

1. Nested virtualization destekli ortamda eBPF ve fanotify testlerini çalıştır.
2. Kernel header otomatik çözümünü gerçek dağıtımlarda doğrula.
3. Olay şemasını AI analiz katmanına bağla.
4. Linux sensörleri için AI entegrasyon testleri ekle.

## AI sonrası ortak motor planı

Linux geliştirmesi, AI çalışma alanı tamamlanana kadar dondurulmuştur. AI
kilometre taşları tamamlandığında Linux için ayrı bir motor yazılmayacak;
Linux sensörleri ortak `core` sözleşmelerine bağlanacaktır.

### Kurulacak ortak katmanlar

- Platform bağımsız `SecurityEvent` olay şeması.
- Entropi, statik analiz ve kanıt kayıtlarının ortak modelleri.
- Ortak risk skoru ve severity sözleşmesi.
- AI’ye gönderilecek güvenli, sınırlı ve yerel olay paketi.
- AI kararının yalnızca öneri olduğu, enforcement kararının yerel politika ile
  verildiği response sözleşmesi.

### Linux yeniden başlatma sırası

1. AI sözleşmelerini `core` altında sabitle.
2. Fanotify olaylarını ortak `SecurityEvent` formatına dönüştür.
3. eBPF olaylarını aynı formata dönüştür.
4. Linux sensörlerini AI runtime’a bağla.
5. Yetkisiz, eksik veya gecikmiş sensörleri `INCONCLUSIVE` olarak bildir.
6. Gerçek Linux makinede kernel, performans ve paketleme testlerini çalıştır.

### Yeniden başlama koşulu

- AI olay ve karar şeması sürümlenmiş olmalı.
- Ortak core testleri geçmeli.
- Fanotify ve eBPF için gerçek Linux kanıtı bulunmalı.
- AI bağlantısı olmadan Linux motoru güvenli fallback ile çalışmalı.
- Hiçbir dosya buluta veya uzak log sistemine gönderilmemeli.

## Ana kod konumları

- `ai/docs/core-migration/`
- `.github/archived/elyra-engine/src/elyra/analyzer/`
- `.github/archived/elyra-engine/src/elyra/monitor/ebpf/`
- `.github/archived/elyra-engine/src/elyra/monitor/fanotify/`
- `scripts/build_pardus_deb.sh`
- `scripts/build_portable_linux_bundle.sh`
- `docs/stage8_fanotify.md`
- `docs/stage9_ebpf.md`
