# log-retention-audit - دليل مختصر بالعربية

أداة تعليمية تعمل دون اتصال لمراجعة إعدادات مجموعات سجلات CloudWatch.

## ماذا تفعل؟

- تقرأ ملف JSON ناتج عن `aws logs describe-log-groups`.
- تطبع الملاحظات: مجموعات بلا مدة احتفاظ، مجموعات بلا مفتاح KMS، مجموعات بلا وسوم، ومجموعات لم تستقبل أحداثًا منذ مدة طويلة.

## ماذا لا تفعل؟

- ليست فحص امتثال؛ مدة الاحتفاظ تعتمد على بياناتك ومتطلباتك.
- ليست حاسبة تكاليف.
- لا تتصل بـ AWS أبدًا؛ تقرأ ملفًا تعطيه لها فقط.

## التشغيل

```
python log_retention_audit.py log-groups-sample.json
python log_retention_audit.py log-groups-sample.json --stale-days 30
python -m unittest -v
```

الكود الأولي كُتب بمساعدة الذكاء الاصطناعي. [TO FILL: ملاحظات مراجعة دهب.]
