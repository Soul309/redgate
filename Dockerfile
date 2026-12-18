FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/caldera_mcp_server.py .

RUN mkdir -p /var/log

EXPOSE 8891

CMD ["python", "caldera_mcp_server.py"]
