FROM ghcr.io/ggml-org/llama.cpp:server
USER root
RUN (apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*) || true
ENV MODEL_REPO=mradermacher/DeepSeek-R1-Distill-Llama-8B-Abliterated-GGUF \
    MODEL_FILE=DeepSeek-R1-Distill-Llama-8B-Abliterated.Q4_K_M.gguf \
    MODEL_SIZE_BYTES=4920737344 \
    MODEL_ALIAS=deepseek-uncensored \
    MODEL_DIR=/data/models \
    CTX_SIZE=4096 THREADS=12 THREADS_BATCH=12 PARALLEL=1 BATCH_SIZE=2048 UBATCH_SIZE=1024 CACHE_REUSE=256 NO_MMAP=1
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh && mkdir -p /data/models
EXPOSE 10000
ENTRYPOINT ["/entrypoint.sh"]
