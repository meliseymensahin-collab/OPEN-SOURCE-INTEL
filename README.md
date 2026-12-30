# OPEN-SOURCE-INTEL

Açık kaynak istihbaratı (OSINT) odaklı analiz ve raporlama çalışmaları için hazırlanmış monorepo projesi.

## Proje Yapısı

- `artifacts/osint-tool`: React / Vite tabanlı ön yüz uygulaması (`src/pages/home.tsx`, raporlama bileşenleri)
- `artifacts/api-server`: Arka plan servisi
- `lib`: Paylaşılan yardımcı kütüphaneler
- `scripts`: Yardımcı betikler
- `attached_assets`: Referans ve veri dosyaları

## Yerel Kurulum ve Çalıştırma

Bu proje `pnpm` çalışma alanı (workspace) kullanır:

    pnpm install

Ön yüzü yerel ortamda başlatmak için:

    cd artifacts/osint-tool
    PORT=5173 BASE_PATH=/ pnpm dev

Uygulama varsayılan olarak `http://localhost:5173` adresinde açılır.

## Notlar

- Farklı işletim sistemleri arasında geçiş yaparken (örneğin Linux/Replit'ten macOS Apple Silicon'a) native paket uyuşmazlıkları yaşanabilir; gerektiğinde `pnpm-lock.yaml` ve `node_modules` yenilenmelidir.
- Monorepo içindeki `catalog:` bağımlılık tanımları nedeniyle bazı standart `npm` komutları doğrudan çalışmayabilir; `pnpm` tercih edilmelidir.
- Canlı dağıtım (örneğin Render Static Site) için `artifacts/osint-tool` dizini ve `BASE_PATH=/` ortam değişkeni dikkate alınmalıdır.

## Sorumluluk Reddi

Bu depo eğitim, araştırma ve açık kaynak veri inceleme amaçlıdır. İlgili mevzuat ve hedef sistemlerin kullanım koşulları çerçevesinde değerlendirilmelidir.
