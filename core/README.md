# Elyra Core

`core/` Linux, Windows ve AI’nin birlikte kullandığı ortak sözleşmelerin yeni
hedef alanıdır.

## Taşınacak ortak modüller

- `analyzer/`: entropy, statik analiz ve PE metadata
- `scoring/`: açıklanabilir risk skorları
- `evidence/`: kanıt ve inconclusive kayıtları
- `events/`: platform bağımsız güvenlik olayları
- `config/`: ortak varsayılanlar ve yapılandırma
- `audit/`: yerel audit kayıtları
- `response/`: ortak karantina ve response sözleşmeleri

## Geçiş durumu

Üretim runtime’ı şu an `elyra-engine/src/elyra/` altında çalışmaktadır. Modüller
önce bağımlılık grafiği çıkarılarak, sonra uyumluluk testleriyle buraya
taşınacaktır. Eski import yolları son modül taşınana kadar korunacaktır.
