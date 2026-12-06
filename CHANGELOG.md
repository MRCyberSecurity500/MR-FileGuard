# Changelog

جميع التغييرات الجوهرية في مشروع **MR FileGuard** موثقة في هذا الملف.

---

## [v1.0.0] - 2026-12-06

### المزايا المضافة (Added)
- **محرك الحماية الاستباقية (`internal/engine`):**
  - مراقبة معتمدة على الأحداث (`ReadDirectoryChangesW` عبر `github.com/fsnotify/fsnotify`) دون استطلاع دوري (Zero Polling).
  - دعم مراقبة الملفات الفردية (`watched_files`) والمجلدات الكاملة ومجلداتها الفرعية (`watched_dirs`) مع اكتشاف وأرشفة المجلدات والملفات الجديدة أثناء التشغيل.
  - معالجة الحفظ الذري (Atomic Saves) عبر مراقبة المجلدات الأب، وآلية **Debounce** مستقلة لكل ملف (`300ms` افتراضياً)، ومنع التكرار عبر بصمة `SHA-256`، وإعادة المحاولة الذكية (`Exponential Backoff`: 5 محاولات بدءاً من `50ms`) عند قفل الملفات.
  - تدوير تلقائي للنسخ الاحتياطية وفق `max_backups_per_file` وحذف النسخ الأقدم بأمان.
- **التشفير وحماية المفاتيح (`internal/security`):**
  - تشفير جميع ملفات الظل (`.shadow/*.bak`) وملفات الأرشيف (`.mrfg`) بخوارزمية **AES-256-GCM** المتدفقة بمقاطع `64 KB` و**Nonce عشوائي فريد** (`crypto/rand`) لكل ملف وربط المقاطع بـ `AAD`.
  - توليد وحماية المفتاح الرئيسي (`master.key`) عبر **Windows DPAPI** (`CryptProtectData` / `CryptUnprotectData`) المرتبط بحساب المستخدم الحالي والجهاز فقط.
  - تصفير شرائح المفاتيح من الذاكرة (`ZeroBytes`) وتقييد صلاحيات المجلدات (`0700`) والملفات (`0600`) ومنع ثغرات Path Traversal.
- **واجهة المستخدم وشريط المهام والتشغيل التلقائي (`ui`, `internal/tray`, `internal/win32`, `cmd/fileguard`):**
  - واجهة رسومية عربية بتصميم Dark Mode Cyber/HUD مدمجة عبر `go:embed` و`github.com/jchv/go-webview2` بدون CGO بأربعة تبويبات (إضافة مجلد/ملف، المجلدات والملفات المراقبة، الأرشيف المشفر والاستعادة، واتصل بنا).
  - حوارات ويندوز الأصلية لاختيار المجلدات والملفات (`SHBrowseForFolderW` و`GetOpenFileNameW`).
  - أيقونة Cyber Shield ذهبية مدمجة متعددة المقاسات (`assets/app.ico`)، وبيانات الإصدار والـ Manifest عبر `go-winres`، وقفل النسخة الواحدة (`CreateMutexW`).
  - أيقونة شريط مهام متزامنة (`github.com/energye/systray`) ونافذة اختيار عند الإغلاق (`Minimize to Tray` أو `Exit Completely`).
  - تفعيل/تعطيل التشغيل التلقائي مع إقلاع ويندوز عبر `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
  - حزمة تثبيت Inno Setup (`installer.iss`) لبناء `MR_FileGuard_Setup.exe` مع إغلاق النسخ قيد التشغيل وتنظيف السجل عند الإزالة.

### الإصلاحات (Fixed)
- **استعادة الملفات والمجلدات المحذوفة بالكامل (`RestoreBackup`):**
  - إضافة فهرس الأرشيف (`archive_targets.json`) للإبقاء على إمكانية الاستعادة (`CanRestore: true`) حتى بعد حذف الملف الأصلي أو المجلد المراقب بالكامل.
  - تخطي خطوة أخذ نسخة ما قبل الاستعادة وإزالة Read-Only عند غياب الملف (`os.ErrNotExist`)، وإزالة سمة `FILE_ATTRIBUTE_READONLY` عند الكتابة فوق ملف موجود.
  - إعادة إنشاء المجلدات المحذوفة تلقائياً عبر `os.MkdirAll(..., 0755)` قبل الاستعادة، ثم إعادة ربط الملف والمجلد بنظام المراقبة (`EnsureTargetWatched`) وتحديث الواجهة فورياً.
  - إصلاح تعارض الأقفال أثناء الإغلاق المتزامن في `stopWatcherLocked` و`emitChange`.
