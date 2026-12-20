FROM ghcr.io/ggml-org/llama.cpp:server
USER root
RUN (apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*) || true
ENV MODEL_REPO=mradermacher/DeepSeek-R1-Distill-Qwen-14B-abliterated-GGUF \
    MODEL_FILE=DeepSeek-R1-Distill-Qwen-14B-abliterated.Q4_K_M.gguf \
    MODEL_SIZE_BYTES=8988110880 \
    MODEL_ALIAS=deepseek-uncensored \
    MODEL_DIR=/data/models \
    CTX_SIZE=8192 THREADS=12 PARALLEL=1 BATCH_SIZE=2048 UBATCH_SIZE=1024
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh && mkdir -p /data/models
EXPOSE 10000
ENTRYPOINT ["/entrypoint.sh"]
