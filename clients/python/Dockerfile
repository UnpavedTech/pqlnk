FROM python:3.13-slim
RUN pip install --no-cache-dir cryptography pynacl kyber-py dilithium-py httpx websockets pytest
WORKDIR /src/clients/python
ENV PYTHONPATH=/src/clients/python PYTHONDONTWRITEBYTECODE=1
