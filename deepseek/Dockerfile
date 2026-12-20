FROM ghcr.io/ggml-org/llama.cpp:server
USER root
RUN (apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*) || true
ENV MODEL_REPO=bartowski/DeepSeek-R1-Distill-Qwen-32B-abliterated-GGUF \
    MODEL_FILE=DeepSeek-R1-Distill-Qwen-32B-abliterated-Q6_K.gguf \
    MODEL_SIZE_BYTES=26886154848 \
    MODEL_ALIAS=deepseek-uncensored \
    MODEL_DIR=/data/models \
    CTX_SIZE=32768 THREADS=12
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh && mkdir -p /data/models
EXPOSE 10000
ENTRYPOINT ["/entrypoint.sh"]
