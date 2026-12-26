# دليل المشروع — فكرة + كود مبسّط (AEGIS)

> ملف واحد يشرح المشروع كله: كل جزء = **الفكرة** + **الكود المهم مبسّط** + **اللي تقوله في المناقشة**.
> الأكواد هنا **مختصرة للفهم** — الكود الكامل في ملفاته الأصلية (المسار مكتوب فوق كل جزء).

---

## 0) الخريطة الكبيرة

4 خدمات (services) بتتكلّم عبر APIs:

```
GRC (419)  ── أهمية الأصول ──►  RED (418) ── ثغرات مؤكدة + لوجات ──►  BLUE (411)
   ▲                                                                      │
   └──────────── الخطر المتبقي (incident) ◄─────────────────────────────┘
RED بيضرب على ──►  LAB TARGET (تطبيق هش)
```

خريطة الملفات:
```
shared/aegis_shared/   العقد المشترك (contracts) + SARIF + bus + القوانين
services/grc/app/       الإدارة والمخاطر (419)
services/blue/app/      المدافع + الذكاء الاصطناعي (411)
services/red/app/       المهاجم (418)
services/lab_target/    التطبيق الهش
frontend/index.html     الواجهة (Console)
```

---

## 1) العقد المشترك — الأساس اللي الكل بيكلّم بيه
**الملف:** `shared/aegis_shared/contracts.py`

**الفكرة:** عشان التلات خدمات تتكلّم من غير لخبطة، بنتفق على **شكل البيانات مرة واحدة ونجمّده**. أي خدمة بتستورد من هنا.

**أهم حاجتين:**

```python
# الثغرة اللي Red بيبعتها — لازم تكون "متأكّدة" (verified)
class Finding(BaseModel):
    asset_id: str
    title: str
    severity: Severity                 # low / high / critical
    cwe_id: str                        # مثال CWE-89 (SQLi)
    verification_status: VerificationStatus   # verified / unverified
    proof_summary: str                 # الدليل

# الحدث (اللوج) بعد توحيده — مع قاعدة "No-Cheating"
class NormalizedEvent(BaseModel):
    source_vendor: str; action: str; raw_log: str
    exercise_run_id: str = ""          # تمييز التمرين (مش feature للـ AI!)

    def ml_safe_dict(self):
        d = self.model_dump()
        for leak in ("exercise_run_id","attack_stage","mitre_hint"):
            d.pop(leak, None)           # نشيلهم قبل الـ ML عشان ميغشّش
        return d
```

**في المناقشة:** "عندنا عقد بيانات مجمّد، والـ ML بياخد بس الـ features النظيفة — شلنا أي علامة بتكشف إنها هجمة عشان الموديل ما يغشّش (DEP-02)."

---

## 2) GRC (419) — الإدارة والمخاطر
**الملفات:** `services/grc/app/engines.py` (الحسابات) + `main.py` (الـ APIs)

### (أ) الخطر بيطلع وينزل — أهم فكرة
**الملف:** `services/grc/app/main.py`

```python
# لما Red يبعت ثغرة مؤكدة → الخطر الأصلي يطلع، والمتبقي يطلع معاه (مفيش حماية لسه)
@app.post("/api/v1/findings")
def ingest_finding(finding):
    if finding.verification_status != "verified":
        raise HTTPException(422)        # نرفض أي ثغرة مش متأكدة
    r["inherent_score"] = min(100, before + bump)   # الأصلي يطلع
    r["residual_score"] = r["inherent_score"]        # المتبقي = الأصلي (مفيش حماية)

# لما Blue يحتوي → المتبقي ينزل تحت الأصلي
@app.post("/api/v1/incidents")
def ingest_incident(incident):
    reduction = 40 if status=="remediated" else 25
    r["residual_score"] = max(0, r["inherent_score"] - reduction)   # المتبقي ينزل
```

**القصة:** 80/80 → (Red يثبت) → 100/100 → (Blue يحتوي) → 100/75.

### (ب) حساب الخطر (ISRM)
**الملف:** `engines.py`
```python
def isrm_score(method, likelihood, impact, exposure=1.0):
    # أبسط طريقة: الخطر = الاحتمال × التأثير
    raw = (likelihood * impact) / 25 * 100 * exposure
    return {"score": raw, "band": _band(raw)}   # 0-100 + تصنيف
```
فيه 6 طرق مختلفة، كل واحدة ليها معادلتها.

### (ج) صرف الميزانية (Knapsack)
**الملف:** `engines.py` → `optimize_safeguards()`
**الفكرة:** عندك ميزانية محدودة وحمايات كل واحدة ليها (تكلفة + مقدار تقليل خطر). عايز **أكبر تقليل خطر** في حدود الميزانية. ده بيتحل بـ Dynamic Programming (مسألة الحقيبة الشهيرة).

### (د) خطة التعافي (BIA)
**الملف:** `engines.py`
```python
def validate_bia(rto_min, wrt_min, mtd_min, rpo_min):
    # قاعدة ثابتة: وقت الإصلاح + الاستئناف لازم ≤ أقصى توقّف مسموح
    timeline_ok = (rto_min + wrt_min) <= mtd_min
    return {"valid": timeline_ok}
```

### (هـ) ربط القوانين + كشف التعارض
**الملف:** `services/grc/app/mapping.py`
بيقارن نص كل بند بالتاني (TF-IDF) + الكلمات المشتركة، ويطلّع علاقة (Equivalent/Overlapping)، ويكشف تعارض زي "احتفظ بالبيانات" ضد "احذفها".

**في المناقشة:** "الحسابات كلها deterministic — الـ AI مش هو اللي بيحسب الخطر، عشان نقدر نثبت كل رقم."

---

## 3) RED (418) — المهاجم
**الملفات:** `services/red/app/` (`guard.py`, `verify.py`, `probes.py`, `main.py`)

### (أ) حاجز الأمان (Allowlist) — أهم ضمان أمان
**الملف:** `guard.py`
```python
ALLOWED_HOSTS = {"localhost","127.0.0.1","lab-target"}
def check(url):
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS and not in_lab_subnet(host):
        raise ScopeViolation("مرفوض — بره المعمل")   # يرفض أي تارجت حقيقي
```
كل طلب بيعدي على ده **قبل** ما يتبعت. مستحيل يهاجم موقع حقيقي.

### (ب) التحقق (Anti-Hallucination) — قلب Red
**الملف:** `verify.py`
```python
def verify_xss(response_html, marker):
    if html.escape(marker) in response_html:   # الموقع عقّم الكود؟
        return False, "مش ثغرة"                  # يبقى مفيش ثغرة
    if marker in response_html:                 # رجع زي ما هو؟
        return True, "XSS مؤكدة"                 # يبقى ثغرة حقيقية
```
**الفكرة:** Red ما بيقولش "فيه ثغرة" إلا لو **أثبتها بدليل**. لو الموقع متحصّن، يرفض — فمفيش نتائج وهمية (0% unverified).

### (ج) المهاجم بيشتغل ويبعت (Campaign)
**الملف:** `main.py`
```python
@app.post("/api/v1/red/campaign")
def campaign(req):
    candidates = [probe_sqli(...), probe_xss(...), ...]   # يجرّب الثغرات
    verified = [c for c in candidates if c.verified]       # يسيب المؤكد بس
    for f in findings:
        peer.post_finding("grc", f)        # يبعت للإدارة → الخطر يطلع
    peer.post_telemetry("blue", attack_logs)   # يبعت أثر الهجوم للمدافع
```
**نقطة مهمة:** هو اللي بيبعت اللوجات لـ Blue تلقائي — عشان Blue يكتشف **لوحده**.

---

## 4) BLUE (411) — المدافع + الذكاء الاصطناعي
**الملفات:** `services/blue/app/` (`normalize.py`, `features.py`, `detect.py`, `soar.py`, `main.py`)

### (أ) توحيد اللوجات
**الملف:** `normalize.py` — بياخد لوجات بأشكال مختلفة (Windows/Linux/Firewall) ويحوّلها لشكل موحّد (`NormalizedEvent`).

### (ب) حساب الأرقام من اللوجات (لوحده)
**الملف:** `features.py`
```python
def extract_features(events):
    return {
      "auth_fail_burst": عدد محاولات الدخول الفاشلة,
      "distinct_hosts":  عدد الأجهزة المختلفة,
      "dns_entropy":     عشوائية أسماء الدومين (قناة مخفية),
      "bytes_out_kb":    حجم البيانات الطالعة, ...
    }
```
**ده اللي اتعدّل عشانك:** البرنامج بيحسب الأرقام دي **بنفسه** من اللوجات، إنت متكتبش حاجة.

### (ج) دماغ الـ AI + الشرح (XAI)
**الملف:** `detect.py`
```python
class Detector:
    def train(self):
        self.model = RandomForestClassifier()   # نموذج تعلّم آلي
        self.model.fit(X, y)                     # اتدرّب على طبيعي vs هجمات
        # + confusion matrix: دقة F1 ≈ 0.96

    def predict(self, feat):
        proba = self.model.predict_proba(feat)   # نسبة إنها هجمة
        return {"malicious": proba>=0.5, "confidence": proba,
                "xai": self._xai(feat)}          # + شرح أنهي رقم أثّر
```
**في المناقشة:** "مش بنطلّع رقم ثقة أعمى — مع كل قرار بيطلع **شرح (XAI)** أنهي features خلّته يقرر كده."

### (د) الاحتواء + الموافقة البشرية (SOAR + HITL)
**الملف:** `soar.py`
```python
def plan_containment(..., criticality_tier, confidence):
    if target in PROTECTED_INFRA:     return "failed"            # ميضربش نفسه
    if criticality_tier <= 2 or confidence < 0.75:
        return "pending_approval"      # أصل مهم → استنى موافقة إنسان
    return "contained"                 # أصل أقل أهمية → احتوِ لوحدك
```
**الفكرة:** الحاجات الخطيرة لازم **إنسان يوافق** — الـ AI ما بيقطعش خدمة مهمة لوحده.

### (هـ) الكشف الذاتي كامل
**الملف:** `main.py`
```python
@app.post("/api/v1/blue/detect/auto")
def detect_auto(req):
    feats = extract_features(EVENTS)   # احسب من اللوجات اللي جت من Red
    return run_detection(feats)        # قرّر + اشرح + خطّط احتواء
```

---

## 5) LAB TARGET — التطبيق الهش
**الملف:** `services/lab_target/app/main.py`
تطبيق "متجر" **بايظ عن قصد** عشان Red يضرب عليه بأمان. مثال:
```python
@app.get("/search")
def search(q):
    return f"<h1>Results for {q}</h1>"   # ثغرة XSS: بيرجع q من غير تعقيم
```
زي دمية الـ crash-test — بيانات وهمية بس، ومعزول في الشبكة.

---

## 6) الربط + الـ Console
- **الربط:** `shared/aegis_shared/bus.py` — كل خدمة بتنادي التانية بـ HTTP (integrated mode)، أو بتشتغل لوحدها بملفات جاهزة (standalone mode) عشان كل مادة تتصحّح لوحدها.
- **الـ Console:** `frontend/index.html` — صفحة واحدة بتنادي الـ 3 خدمات وتجمّع كل حاجة بصرياً (زرار Run Full Loop بيعمل اللوب كله).

---

## 7) أسئلة المناقشة المتوقّعة (Cheat Sheet)

| لو سألك | قول |
|---|---|
| إزاي تضمن إن المهاجم ما يضربش حاجة حقيقية؟ | **Allowlist guard** — كل طلب يتفحص قبل ما يتبعت (`guard.py`). |
| إزاي تتأكد إن الثغرة مش وهمية؟ | **Verifier** بيثبتها بدليل، نرفض أي unverified (`verify.py`). |
| الـ AI بيقرر لوحده؟ القرارات الخطيرة؟ | لأ — **HITL**: الأصول المهمة تستنى موافقة بشرية (`soar.py`). |
| ليه الـ AI ما بيغشّش؟ | شلنا علامات التمرين قبل الـ features (**DEP-02**, `ml_safe_dict`). |
| إزاي الخطر بيتحدّث؟ | Webhooks: finding → الأصلي يطلع، incident → المتبقي ينزل (`grc/main.py`). |
| دقة الكشف؟ | RandomForest، **F1 ≈ 0.96** مع confusion matrix حقيقية (`detect.py`). |
| ليه كل خدمة لوحدها؟ | عشان كل مادة تتبني وتتصحّح standalone، وتتجمّع integrated (`bus.py`). |

---

**نصيحة أخيرة:** كل عضو في التيم ياخد جزء (Red / Blue / GRC) ويبقى عارف **ملفاته الـ 3-4** والأسئلة اللي فوق. وإنت كقائد، افهم **الـ Loop** (الجزء 0 و2-أ) كويس — دي الحاجة اللي بتربط كل حاجة.
