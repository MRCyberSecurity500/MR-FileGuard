<div align="center">

# 🛡️ MR FileGuard

**درع الحماية الاستباقي وتشفير النسخ الاحتياطية لأنظمة ويندوز**  
*(Pre-Modification File & Folder Protection Agent — Pure Go, Event-Driven, Zero CGO)*

[![Go Version](https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![CGO](https://img.shields.io/badge/CGO-Disabled%20(Pure%20Go)-10B981?style=for-the-badge)](https://pkg.go.dev/)
[![Encryption](https://img.shields.io/badge/Crypto-AES--256--GCM%20%2B%20DPAPI-D4AF37?style=for-the-badge)](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

</div>

---

## 📖 نبذة عن المشروع (Overview)

**MR FileGuard** هو تطبيق سطح مكتب وخدمة خلفية (Background Agent) خفيفة وآمنة لنظام **Windows**، مبني بالكامل بلغة **Go النقية (`CGO_ENABLED=0`)**. يهدف إلى حماية الملفات الحساسة والمجلدات الكاملة من التعديل الخاطئ، أو تلف البيانات، أو الحذف المفاجئ، أو الحفظ الذري (Atomic Saves)، أو الكتابة التخريبية (مثل هجمات الفدية).

### لماذا استراتيجية نسخة الظل الاستباقية (Pre-Modification Shadow Cache)؟
لأن البرامج في وضع المستخدم (User-Mode) على نظام ويندوز لا تستطيع منع عمليات الكتابة على القرص دون تعريف نواة (Kernel Minifilter Driver)، يعتمد **MR FileGuard** على استراتيجية استباقية تعتمد كلياً على الأحداث (Event-Driven):
1. فور إضافة ملف أو مجلد للمراقبة، يحسب المحرك بصمته الرقمية (`SHA-256`) ويحفظ نسخة أولية نظيفة ومشفرة داخل مجلد مخفي (`.shadow`).
2. عند حدوث أي تعديل أو إعادة تسمية أو حذف عبر واجهة نظام ويندوز الأصلية (`ReadDirectoryChangesW`)، يقوم المحرك **فوراً بترقية نسخة الظل الأصلية (ما قبل التعديل)** إلى الأرشيف المؤرخ المشفر (`.mrfg`) **قبل** تحديث الظل بالنسخة الجديدة.
3. النتيجة: استرجاع مضمون للنسخة السليمة السابقة مع استهلاك شبه معدوم للمعالج (0% CPU في وضع الخمول) ودون أي حلقات استطلاع (No Polling).

---

## ✨ أبرز المميزات (Key Features)

- **مراقبة استباقية للملفات والمجلدات الكاملة (`watched_files` & `watched_dirs`):**
  - مراقبة شجرة المجلدات بالكامل ومجلداتها الفرعية تلقائياً، مع اكتشاف وأرشفة أي مجلدات أو ملفات جديدة تُنشأ أثناء التشغيل.
  - معالجة ذكية للحفظ الذري (Atomic Saves: كتابة ملف مؤقت ثم حذف الأصل وإعادة التسمية) عبر مراقبة المجلدات الأب.
  - آلية **Debounce** مستقلة لكل ملف (افتراضياً `300ms`) لتجميع التعديلات المتلاحقة، ومقارنة بصمات `SHA-256` لمنع التكرار عند لمس البيانات الوصفية فقط.
  - إعادة محاولة ذكية (Exponential Backoff: حتى 5 محاولات بدءاً من `50ms`) للتعامل مع أقفال الملفات المؤقتة في ويندوز (`Sharing Violation`).

- **تشفير عسكري (`AES-256-GCM` + `Windows DPAPI`):**
  - تشفير جميع ملفات الظل (`.shadow/*.bak`) والنسخ المؤرشفة (`archive/*.mrfg`) بتدفق **AES-256-GCM** بمقاطع `64 KB` مع **Nonce عشوائي فريد (12 بايت)** لكل ملف وربط كل مقطع ببيانات المصادقة (`AAD`) لمنع التلاعب أو الاقتطاع.
  - حفظ المفتاح الرئيسي (`master.key`) مشفراً عبر حماية نظام ويندوز الأصلية **Windows DPAPI** (`CryptProtectData` / `CryptUnprotectData`)، مما يربطه بحساب المستخدم الحالي على نفس الجهاز فقط.
  - تصفير المفاتيح من الذاكرة (`ZeroBytes`) فور الاستخدام وعند الإغلاق، وضبط صلاحيات المجلدات (`0700`) والملفات (`0600`)، وامتداد `.mrfg` لمنع فتح النسخ عن طريق الخطأ.

- **استعادة ذكية وإعادة بناء تلقائية (`Smart Restore`):**
  - السماح بالاستعادة وفك التشفير حتى إذا حُذف الملف الأصلي أو حُذف المجلد المراقب بالكامل من القرص بفضل فهرس المسارات الآمن (`archive_targets.json`).
  - إعادة إنشاء المجلدات المفقودة تلقائياً (`os.MkdirAll(..., 0755)`)، وإزالة سمة `Read-Only` عند الكتابة فوق ملف موجود، وأخذ نسخة احتياطية من الحالة الحالية تلقائياً قبل الاستبدال.
  - **إعادة ربط فورية بالمراقبة:** يعيد المحرك ربط الملف والمجلد المستعاد بنظام المراقبة (`EnsureTargetWatched`) وتحديث الواجهة تلقائياً دون الحاجة لإعادة الإضافة يدوياً.

- **أداء خفيف وتكامل كامل مع ويندوز (`Pure Go`):**
  - واجهة رسومية داكنة حديثة (`Dark Mode Cyber/HUD`) باللغة العربية مدمجة عبر `embed` وتعمل بواسطة `go-webview2`.
  - نوافذ اختيار المجلدات والملفات الأصلية في ويندوز (`SHBrowseForFolderW` و`GetOpenFileNameW`) بدون كتابة مسارات يدوياً.
  - أيقونة شريط مهام (`System Tray`) متزامنة مع نافذة اختيار ذكية عند الضغط على زر الإغلاق (`Minimize to Tray` أو `Exit Completely`).
  - قفل النسخة الواحدة (`Single-Instance Named Mutex`)، وتدوير تلقائي للنسخ القديمة (`max_backups_per_file`)، ودعم التشغيل التلقائي عند إقلاع ويندوز (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).

---

## 📸 لقطات من واجهة التطبيق (Screenshots)

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/01-dashboard-add.png" alt="إضافة مجلد للمراقبة والإعدادات" width="100%" />
      <br />
      <sub><b>1. الرئيسية وإضافة مجلد/ملف والإعدادات السريعة</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/02-watched-items.png" alt="المجلدات والملفات قيد المراقبة" width="100%" />
      <br />
      <sub><b>2. قائمة المجلدات والملفات المراقبة والإحصائيات</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/03-backups-restore.png" alt="النسخ الاحتياطية المشفرة والاستعادة" width="100%" />
      <br />
      <sub><b>3. سجل النسخ الاحتياطية المشفرة (.mrfg) وخيارات الاستعادة</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/04-contact-about.png" alt="اتصل بنا وبيانات المطور" width="100%" />
      <br />
      <sub><b>4. صفحة اتصل بنا وبيانات المطور</b></sub>
    </td>
  </tr>
</table>

---

## 🏗️ المعمارية التقنية وهيكلة المشروع (Architecture & Project Structure)

```text
MR FileGuard/
├── assets/
│   ├── screenshots/             # لقطات شاشة واجهة التطبيق (PNG 1280x800)
│   ├── app.ico                  # أيقونة Cyber Shield متعددة المقاسات (16, 32, 48, 256)
│   └── embed.go                 # تضمين الأيقونة برمجياً via //go:embed
├── cmd/
│   └── fileguard/
│       ├── main.go              # نقطة الدخول، ربط WebView2 RPC، وقفل النسخة الواحدة
│       └── main_test.go         # اختبارات دورة الحياة والاستعادة وإعادة المراقبة
├── internal/
│   ├── config/
│   │   ├── config.go            # تحليل والتحقق من config.json والحفظ الذري (0600)
│   │   └── config_test.go       # اختبارات التحقق من المسارات والمجلدات
│   ├── engine/
│   │   ├── archive.go           # جرد الأرشيف، الحذف الآمن، والاستعادة وفك التشفير
│   │   ├── rotation.go          # تدوير النسخ وحذف الأقدم حسب max_backups_per_file
│   │   ├── shadow.go            # إدارة .shadow المخفي، SHA-256، الفهرسة، وإعادة المحاولة
│   │   ├── watcher.go           # مراقبة المجلدات والملفات عبر fsnotify والـ Debounce
│   │   └── *_test.go            # اختبارات المحرك والأقفال والحفظ الذري والاستعادة
│   ├── security/
│   │   ├── crypto.go            # AES-256-GCM المتدفق + Windows DPAPI + ZeroBytes
│   │   └── crypto_test.go       # اختبارات التشفير وDPAPI واكتشاف التلاعب
│   ├── tray/
│   │   ├── tray.go              # أيقونة وقائمة شريط المهام (github.com/energye/systray)
│   │   └── tray_test.go         # اختبار بنية ملف الأيقونة المدمج
│   └── win32/
│       ├── win32.go             # حوارات ويندوز، اعتراض WM_CLOSE، وسجل التشغيل التلقائي
│       └── win32_test.go        # اختبارات هياكل Win32 وسجل التشغيل التلقائي
├── ui/
│   ├── embed.go                 # تضمين واجهة الويب via //go:embed
│   └── index.html               # واجهة Dark Cyber/HUD RTL بأربعة تبويبات
├── winres/
│   └── winres.json              # تعريف موارد ويندوز والأيقونة وبيانات الإصدار
├── config.json                  # ملف الإعدادات الافتراضي
├── installer.iss                # سكريبت حزمة التثبيت (Inno Setup 6)
├── go.mod                       # اعتماديات Go (CGO_ENABLED=0)
├── CHANGELOG.md                 # سجل التغييرات
├── LICENSE                      # رخصة MIT
└── README.md                    # دليل المشروع
```

### دور الحزم البرمجية الأساسية:
| الحزمة | المسؤولية |
| :--- | :--- |
| `cmd/fileguard` | تنسيق دورة حياة التطبيق، ربط دوال الواجهة (`w.Bind`)، ومزامنة `Watcher` و`System Tray` و`Single-Instance Mutex`. |
| `internal/engine` | قلب الحماية الاستباقية: مراقبة `fsnotify`، إدارة `.shadow` المخفي، الأرشفة المشفرة `.mrfg`، تدوير النسخ، والاستعادة الذكية. |
| `internal/security` | طبقة التشفير `AES-256-GCM` المتدفقة وحماية المفتاح الرئيسي عبر `Windows DPAPI` وتصفير الذاكرة. |
| `internal/config` | قراءة وتحقق وحفظ [`config.json`](config.json) ذرياً مع منع تعارض مسارات `backup_dir` و`watched_dirs`/`watched_files`. |
| `internal/win32` | استدعاءات Win32 النقية بدون CGO: `GetOpenFileNameW`، `SHBrowseForFolderW`، `WM_CLOSE`، و`HKCU\...\Run`. |
| `internal/tray` & `ui` | واجهة سطح المكتب المدمجة عبر `go-webview2` وأيقونة شريط المهام عبر `energye/systray`. |

---

## 🚀 دليل التثبيت والاستخدام (Installation & Usage)

### أولاً: التثبيت للمستخدمين
1. حمّل حزمة التثبيت **`MR_FileGuard_Setup.exe`** من صفحة الإصدارات (Releases) وشغّلها.
2. أثناء التثبيت يمكنك اختيار:
   - إنشاء أيقونة على سطح المكتب (**Create Desktop Icon**).
   - تفعيل التشغيل التلقائي عند إقلاع ويندوز (**Start MR FileGuard automatically with Windows**).
3. يتطلب تشغيل الواجهة الرسومية وجود **Microsoft Edge WebView2 Runtime** (مثبت افتراضياً في Windows 10/11).

### ثانياً: طريقة الاستخدام عبر الواجهة الرسومية
1. **إضافة مجلد أو ملف للمراقبة:**
   - من التبويب الأول، اضغط **`📂 اختيار مجلد من الجهاز`** لمراقبة مجلد كامل بجميع ملفاته ومجلداته الفرعية، أو **`📄 أو اختيار ملف محدد فقط`**.
   - حدّد مجلد حفظ النسخ المشفرة، والحد الأقصى للنسخ (`max_backups_per_file`)، ومهلة `Debounce`، ومفتاح **التشغيل التلقائي عند إقلاع ويندوز** (يتم الحفظ والتطبيق فورياً في `config.json`).
2. **إدارة المجلدات والملفات المراقبة:**
   - من التبويب الثاني، يمكنك متابعة عدد الملفات وحجمها وعدد النسخ المشفرة المحفوظة لكل عنصر، أو فتح المسار مباشرة أو إزالته من المراقبة.
3. **استعادة النسخ الاحتياطية (Restore):**
   - من التبويب الثالث (**النسخ الاحتياطية**)، ابحث عن النسخة المطلوبة واضغط **`استعادة هذه النسخة`**.
   - يقوم التطبيق بفك التشفير، إعادة إنشاء أي مجلدات محذوفة تلقائياً، كتابة النسخة السليمة، وإعادة ربطها بالمراقبة الفورية.
4. **الإغلاق والعمل في الخلفية:**
   - عند الضغط على زر **`X`** تظهر نافذة اختيار للعمل في الخلفية (**Minimize to Tray**) أو الإغلاق النهائي (**Exit Completely**).

---

## 🛠️ البناء من المصدر (Building from Source)

> **المتطلبات:** Go `1.23+` (تم الاختبار على `1.27.3`)، ونظام Windows 10/11 x64، وInno Setup 6 لبناء ملف التثبيت.

1. **استنساخ المستودع وتشغيل جميع الاختبارات (بدون CGO):**
   ```powershell
   $env:CGO_ENABLED="0"
   go vet ./...
   go test -timeout 30s -count=1 -v ./...
   ```

2. **توليد ملف موارد ويندوز (`rsrc_windows_amd64.syso`) باستخدام `go-winres`:**
   ```powershell
   $env:CGO_ENABLED="0"
   go run github.com/tc-hib/go-winres@latest make --in winres/winres.json --arch amd64 --out cmd/fileguard/rsrc
   ```

3. **بناء الملف التنفيذي النهائي بدون نافذة طرفية:**
   ```powershell
   $env:CGO_ENABLED="0"
   go build -ldflags="-s -w -H windowsgui" -o "MR FileGuard.exe" ./cmd/fileguard
   ```

4. **بناء حزمة التثبيت القابلة للتوزيع عبر Inno Setup (`ISCC.exe`):**
   ```powershell
   # لتثبيت Inno Setup عبر winget إذا لم يكن مثبتاً:
   winget install JRSoftware.InnoSetup

   # تجميع الحزمة داخل مجلد dist\MR_FileGuard_Setup.exe:
   & "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe" installer.iss
   ```

---

## 🔒 الشفافية الأمنية (Security & VirusTotal Note)

قد تُظهر بعض محركات الحماية أو موقع **VirusTotal** تنبيهات كاذبة (**False Positives**) عند فحص الملفات التنفيذية المبنية بلغة Go، وذلك للأسباب التقنية التالية:
- عدم توقيع الملف التنفيذي بشهادة توقيع رقمي تجارية (Code Signing Certificate) مدفوعة.
- استخدام رايات تقليص الحجم وإخفاء الطرفية (`-ldflags="-s -w -H windowsgui"`) التي يعتمدها مطورو تطبيقات سطح المهام في ويندوز.
- استخدام استدعاءات Win32 الأصلية للتفاعل مع نظام التشغيل (مثل `CryptProtectData` لتشفير المفتاح عبر DPAPI، و`CreateMutexW`، وتعديل مفتاح `Run` في السجل للتشغيل التلقائي عند رغبة المستخدم).

لضمان الشفافية الكاملة:
- الكود المصدري مفتوح بالكامل وقابل للمراجعة والبناء الحتمي (`CGO_ENABLED=0`) من المصدر.
- يمكنك التحقق من سلامة الملف التنفيذي عبر بصمة `SHA-256` ومطابقتها مع البصمة المنشورة في الإصدارات:
  ```powershell
  Get-FileHash "MR FileGuard.exe" -Algorithm SHA256
  Get-FileHash "dist\MR_FileGuard_Setup.exe" -Algorithm SHA256
  ```

---

## 👨‍💻 المطور والتواصل (Developer & Contact)

- **المطور:** `المهندس مجد رشاد (Eng. Majd Rashad)`
- **قناة التليجرام الأساسية:** https://t.me/ENGNEER_MR
- **مجتمع الكورسات:** https://t.me/+2gj82Q1YuGliNTRk
- **الحساب الشخصي (تليجرام):** `@h_no_i` — https://t.me/h_no_i
- **البريد الإلكتروني الرسمي:** [mr.community.sec@gmail.com](mailto:mr.community.sec@gmail.com)
