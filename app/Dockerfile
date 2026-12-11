# ベースイメージはダイジェスト値で固定する（タグの付け替えで中身が変わらないように）
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY requirements.txt constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt

COPY main.py .
RUN chown -R appuser:appuser /app

USER appuser
EXPOSE 8000
# アクセスログは出さない（URL の受付キーを残さないため）。X-Forwarded-For は uvicorn に解釈させず、接続元の判定はアプリが行う
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers"]
