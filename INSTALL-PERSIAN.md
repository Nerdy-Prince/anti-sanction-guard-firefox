# نصب دائمی AntiSanction Guard روی فایرفاکس

فایرفاکس (نسخهٔ عادی/ESR/Developer) فقط افزونه‌ای را **دائمی** نصب می‌کند که
**موزیلا امضایش کرده باشد**. یک نسخهٔ امضاشده آماده است و با یک کلیک برای همیشه
نصب می‌شود (دیگر `about:debugging` لازم نیست).

## راه ۱ — نصب از فایل امضاشده (ساده‌ترین)

۱. فایل امضاشده را دانلود کن:
   `anti-sanction-guard-firefox-3.3.0-signed.xpi`
   (از بخش Releases همین مخزن، دارایی با نام `...-signed.xpi`).

۲. یکی از این دو کار:
   - فایل را در فایرفاکس **باز کن** (Open / Open with Firefox)؛ یا
   - برو به `about:addons` → آیکن چرخ‌دنده → **Install Add-on From File…** →
     فایل `.xpi` را انتخاب کن.

۳. تأیید کن. تمام — افزونه دائمی نصب شد و بعد از ریاستارت هم می‌ماند.

> [!TIP]
> با اجرای دوبارهٔ `web-ext sign` روی همان شناسهٔ افزونه، نسخهٔ جدید **جای
> نسخهٔ قبلی را در همان محل می‌گیرد** (به‌روزرسانی درجا). لازم نیست حذف/نصب کنی.

## راه ۲ — از فروشگاه AMO (برای همه، با جستجو)

نسخهٔ عمومی در AMO ثبت شده و در حال **بازبینی موزیلا** است. بعد از تأیید،
با جستجوی «AntiSanction Guard» در
<https://addons.mozilla.org/firefox/> نصب یک‌کلیکی می‌شود و به‌طور خودکار
به‌روز می‌شود. (تا قبل از تأیید، راه ۱ را استفاده کن.)

## راه ۳ — ساخت و امضای خودت (نگه‌دارنده)

```bash
# یک‌بار: کلیدهای API از https://addons.mozilla.org/developers/addon/api/key/
export WEB_EXT_API_KEY='user:NNNNNN:NN'
export WEB_EXT_API_SECRET='…'

# امضای خودتوزیعی (بدون انتظار بازبینی) → فایل .xpi دائمی
bash scripts/sign-and-publish.sh
# یا مستقیم:
web-ext sign --channel unlisted --artifacts-dir web-ext-artifacts --no-input
```

برای ارسال به فروشگاه (بازبینی‌شده):

```bash
CHANNEL=listed bash scripts/sign-and-publish.sh
```

### انتشار خودکار با CI

workflow موجود در `.github/workflows/release.yml` روی هر تگ اجرا می‌شود، با
سکرت‌های مخزن (`WEB_EXT_API_KEY`، `WEB_EXT_API_SECRET`) امضا می‌کند و فایل
`.xpi` امضاشده را به همان Release می‌چسباند. کافی است سکرت‌ها را در
Settings → Secrets and variables → Actions بگذاری.

## نکته‌های مهم

- **شناسهٔ افزونه:** `anti-sanction-guard@nerdy-prince` — همین باعث می‌شود
  نسخه‌های بعدی روی هم به‌روز شوند.
- **نام:** روی AMO باید بدون علامت تجاری Mozilla/Firefox باشد (به همین دلیل
  نام افزونه «AntiSanction Guard» است).
- **نسخهٔ آزمایشی (temp):** فقط برای توسعه است و با بستن فایرفاکس پاک می‌شود.
- کلیدهای AMO یک راز هستند؛ در `.gitignore` هستند و هرگز کامیت نمی‌شوند.

---

**Crafted with NP Developer by Nerdy Prince.**
