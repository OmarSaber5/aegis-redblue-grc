# AEGIS — ملف تسليم الفريق (Team Handoff)

> **للفريق:** ده كل اللي تحتاجه عشان تفهم المشروع، تشغّله، وتكمّل عليه.
> **عشان تكمّل مع Claude:** افتح Claude، **ارفع ملف المشروع المضغوط (`aegis-capstone.zip`)** + الملفين دول:
> `docs/TEAM_HANDOFF.md` و `docs/CODE_WALKTHROUGH_AR.md`، واكتبله:
> *"ده مشروع كابستون أمن سيبراني (Red/Blue/GRC). اقرأ ملف الـ Handoff والـ Walkthrough وساعدني أفهم/أعدّل الجزء الفلاني."*

---

## 1) المشروع ده إيه؟
نظام أمن سيبراني مدمج بيجمع 3 مواد في نظام واحد بيتكلّم مع نفسه:
- 🔴 **Red (CNC 418):** مهاجم بيثبت الثغرات بالدليل.
- 🔵 **Blue (CNC 411):** مدافع بذكاء اصطناعي بيكتشف ويشرح ويحتوي.
- 🟢 **GRC (CNC 419):** إدارة بتحسب المخاطر وتربط القوانين وتعتمد القرارات.

**الفكرة المحورية (الـ Loop):** Red يثبت ثغرة → خطر GRC يطلع (80→100) → Red يبعت أثر الهجوم لـ Blue → Blue يكتشف لوحده ويحتوي (بموافقة بشرية) → خطر GRC ينزل (100→75).

---

## 2) إزاي تشغّله (الطريقة المضمونة — بدون Docker)

**المتطلب:** Python 3.11+ متثبّت (مع "Add to PATH" على ويندوز). تأكد: `python --version`.

```bash
# 1) افتح terminal جوه فولدر المشروع
cd .../aegis-capstone/redblue-grc-platform

# 2) أمر واحد يركّب ويشغّل كل حاجة (أول مرة بس بياخد وقت)
python scripts/run_local.py

# 3) افتح المتصفح
http://127.0.0.1:8080        # الواجهة (Console)

# 4) دوس زرار "Run Full Loop" — هيشتغل اللوب كله قدامك
```

لإيقاف كل حاجة: ارجع للـ terminal واضغط `Ctrl+C`.
لو ثبّت المتطلبات قبل كده، استخدم: `python scripts/run_local.py --no-install` (أسرع).

**بديل (Docker):** `docker compose up --build` ثم افتح `http://localhost:8080`.

---

## 3) حل المشاكل الشائعة (مهم!)

| المشكلة | الحل |
|---|---|
| **"Failed to fetch"** في الواجهة | خدمات قديمة لسه شغّالة. اقفل كل terminal، شغّل `taskkill /F /IM python.exe` (ويندوز)، وأعد التشغيل. |
| **النقط حمرا** فوق في الواجهة | الخدمات مش شغّالة — تأكد إن `run_local.py` شغّال وطلّع كل الخدمات `[OK]`. |
| **الخطر المتبقي (residual) مش بينزل** | لازم تدوس **Approve** قبل **Report to GRC**. من غير موافقة، الاحتواء ما بيتمّش → الخطر يفضل عالي (ده صح، مش باگ). |
| **Red مش بيلاقي ثغرات في Swagger** | تأكد إن `target_base` = `http://127.0.0.1:8099` (مش `lab-target:8000` اللي للـ Docker). |
| **المكتبات مش بتتركّب** | على ويندوز ممكن تحتاج "Microsoft C++ Build Tools" لبعض المكتبات. |

---

## 4) خريطة الملفات

```
shared/aegis_shared/   العقد المشترك (contracts) + SARIF + bus + القوانين
services/grc/app/       GRC (419): engines.py (الحسابات), mapping.py, rag.py, main.py
services/blue/app/      Blue (411): normalize.py, features.py, detect.py, soar.py, main.py
services/red/app/       Red (418): guard.py, verify.py, probes.py, main.py
services/lab_target/    التطبيق الهش (التارجت)
frontend/index.html     الواجهة (Console)
docs/                   الشرح + التتبّع + القرارات المعمارية + دليل الكود
tests/ + services/*/tests/   الاختبارات (37 تست)
scripts/               run_local.py (تشغيل) · e2e.py (عرض) · run_tests.sh (اختبار)
```

---

## 5) تقسيم العمل المقترح على الفريق
كل عضو يملك جزء ويعرف ملفاته والأسئلة المتوقّعة (موجودة في `CODE_WALKTHROUGH_AR.md`):
- **عضو 1 — Red (418):** `guard.py` + `verify.py` + `probes.py` + `main.py`.
- **عضو 2 — Blue (411):** `normalize.py` + `features.py` + `detect.py` + `soar.py`.
- **عضو 3 — GRC (419):** `engines.py` + `mapping.py` + `rag.py` + `main.py`.
- **عضو 4 — الربط + الواجهة + التشغيل:** `shared/` + `frontend/` + `docker-compose.yml`.
- **القائد:** يفهم **الـ Loop** كله ويربط الأجزاء ببعض.

---

## 6) للتصحيح والاختبار
```bash
bash scripts/run_tests.sh     # يشغّل كل الاختبارات (لازم يطلع ALL SUITES PASSED)
python scripts/e2e.py         # عرض اللوب الكامل في الـ terminal (بدون واجهة)
```

---

## 7) اللي لسه ناقص (للي عايز يزوّد درجات)
- توصيل **LLM حقيقي** في أماكن محدّدة (triage / RAG / planner) — دلوقتي منطق deterministic.
- **EVE-NG الفعلي** (أجهزة FortiGate/Cisco حقيقية) — دلوقتي بنحاكي اللوجات.
- تفاصيل كل feature وحالتها (✅/🟡/🧩) في `docs/SRS_TRACEABILITY.md`.

---

## 8) أمثلة أسئلة تسألها لـ Claude عشان تكمّلوا
- "اشرحلي ملف `services/red/app/verify.py` سطر سطر."
- "إزاي أضيف ثغرة جديدة لـ Red؟"
- "وصّلّي LLM حقيقي في الـ triage بتاع Blue."
- "اعملي الـ technical report 8–10 صفحات من المشروع ده."
- "جهّزلي أسئلة محتملة للمناقشة الفردية عن جزء GRC."

---

**ابدأ من هنا:** شغّل المشروع (قسم 2)، دوس Run Full Loop، وبعدها اقرأ `CODE_WALKTHROUGH_AR.md` وانت شايف النظام شغّال قدامك.
