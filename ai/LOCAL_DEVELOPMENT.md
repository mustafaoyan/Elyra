# Elyra AI yerel geliştirme sözleşmesi

AI modeli çalıştırma ve eğitim işlemleri geliştiricinin yerel bilgisayarında
yapılır. GitHub yalnızca kodu, küçük metadata dosyalarını, manifestleri,
checksum değerlerini ve özet raporları tutar.

## Yerel klasörler

Windows:

```text
C:\Users\<kullanıcı>\.elyra\models\chat\model.gguf
C:\Users\<kullanıcı>\.elyra\ai\datasets\
C:\Users\<kullanıcı>\.elyra\ai\checkpoints\
```

Linux:

```text
~/.elyra/models/chat/model.gguf
~/.elyra/ai/datasets/
~/.elyra/ai/checkpoints/
```

Repo içindeki `ai/local/`, `ai/checkpoints/`, `ai/runs/` ve `ai/outputs/`
klasörleri `.gitignore` ile korunur. Bu klasörler yerel deneyler için
kullanılabilir, ancak model ağırlıkları ve checkpoint’ler commit edilmez.

## GitHub’a gönderilecekler

- Kaynak kod
- Eğitim ve değerlendirme scriptleri
- `config/llm.json` gibi model profilleri
- Dataset manifestleri ve sürümleri
- SHA-256 checksum bilgileri
- Özet metrikler ve raporlar
- Deneyin hangi model/config ile yapıldığını belirten metadata

## Yerel çalışma akışı

1. Modeli kullanıcı model klasörüne indir.
2. `ai/config/llm.json` ile aktif modeli seç.
3. AI testlerini çalıştır.
4. Eğitimi veya benchmark’ı yerel GPU ile yürüt.
5. Büyük çıktıları yerel `ai/runs/` veya `~/.elyra/ai/checkpoints/` altında tut.
6. Sonuçların özetini JSON/Markdown raporu olarak `ai/reports/` içine yaz.
7. Kod, config, manifest ve raporu commit et. Büyük ağırlıkları commit etme.

## Güvenlik sınırı

Yerel model dosyası çalıştırılmadan önce checksum doğrulanır. LLM; dosya
çalıştırma, silme, karantina, kernel kararı veya ağ erişimi yetkisine sahip
değildir. Güvenlik aksiyonları deterministik politika katmanında kalır.
