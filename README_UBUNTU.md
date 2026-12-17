# تشغيل AegisScan على Ubuntu

يدعم هذا المسار Ubuntu أو Debian على معمارية `amd64`. التشغيل التطويري يتضمن هدف مختبر محلياً اسمه `aegis-scan-target`؛ لا يمنح ذلك تفويضاً لفحص أي هدف خارجي.

## المتطلبات

- Docker Engine مع Compose plugin وBuildx.
- اتصال شبكي لسحب صور الحزم والحاويات.
- صلاحية تشغيل Docker، ومساحة كافية لبناء الصور وتخزين قاعدة البيانات.
- لا حاجة إلى Python أو Node على المضيف عند استخدام Compose فقط.

تحقق من الأدوات:

```bash
docker version
docker compose version
docker buildx version
```

## التجريب التطويري المحلي

من جذر المستودع:

```bash
sh START_UBUNTU.sh
```

ينشئ السكربت `aegis-platform/backend/.env` من المثال عند غيابه، ولا يستبدل ملفاً موجوداً. قيم المثال مخصصة للتطوير فقط، وتستخدم أسماء خدمات Docker `postgres` و`redis`. لا تستخدم كلمات المرور الافتراضية في الإنتاج.

أو نفّذ الخطوات يدوياً:

```bash
cd aegis-platform
cp backend/.env.example backend/.env   # مرة واحدة فقط
docker compose up -d --build
docker compose ps
```

الواجهة: `http://localhost`، وDjango على المنفذ `8000`، وFastAPI على `8001`.

فحص السجلات والحالة:

```bash
docker compose ps
docker compose logs --tail=100 django fastapi scanner_worker
curl --fail http://localhost:8000/health/
curl --fail http://localhost:8001/ready
```

إيقاف بيئة التطوير مع الاحتفاظ بالبيانات:

```bash
docker compose down
```

## اختبارات قبل التجريب

```bash
python3 -m pytest tests -q

cd aegis-platform/backend
python3 -m pytest fastapi_app enterprise tests -q

cd ../frontend
npm ci
npm test -- --run
npm run build
npm run lint
npm run audit:ui
```

تحتاج بعض اختبارات الخلفية إلى PostgreSQL وRedis، وبعضها يتطلب أدوات الماسحات داخل صور Docker. نجاح اختبارات SQLite أو الواجهة وحده لا يثبت جاهزية PostgreSQL أو workers أو egress.

## الإنتاج

الإنتاج ليس `START_UBUNTU.sh`. جهّز أسراراً فريدة، وشهادات TLS، ونطاقاً مصرحاً به، وسياسات النسخ الاحتياطي والمراقبة، ثم راجع `aegis-platform/scripts/production_host_bootstrap.sh`. لا تضع الأسرار في Git أو في المحادثة.

استخدم الملف الأساسي مع overlay الإنتاج، وليس overlay وحده:

```bash
cd aegis-platform
docker compose -f docker-compose.yml -f docker-compose.prod.yml config --format json > /tmp/aegisscan-production-compose.json
python3 scripts/production_policy_gate.py /tmp/aegisscan-production-compose.json
```

لا تشغّل الإنتاج إذا أعادت البوابة أي failure. بعد نجاحها فقط:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.prod.yml ps
```

## مزامنة نسخة Ubuntu مع GitHub

بعد اختيار إصدار `main` تم التحقق منه:

```bash
git fetch origin main
git switch main
git pull --ff-only origin main
git status --short --branch
git log -1 --oneline
```

لا تستخدم `git pull` لإخفاء تعديلات محلية أو حل تعارضات داخل نسخة تجريبية. احتفظ بالتغييرات في فرع وPull Request، ولا تكتب مباشرة إلى `main`.
