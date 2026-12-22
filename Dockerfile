FROM python:3.13-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends 7zip && rm -rf /var/lib/apt/lists/*
COPY requirements*.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-code.txt
COPY *.py ./
COPY rules ./rules
COPY engin[e] ./engine
RUN useradd -m scanner
USER scanner
ENV HOME=/tmp
ENTRYPOINT ["python", "/app/malpeel.py"]
