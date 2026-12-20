FROM nousresearch/hermes-agent:stable
USER root
ENV HERMES_DASHBOARD=1 \
    API_SERVER_ENABLED=true \
    API_SERVER_HOST=0.0.0.0 \
    API_SERVER_PORT=8642
COPY entrypoint.sh /entrypoint.sh
COPY proxy.py /proxy.py
RUN chmod 755 /entrypoint.sh && mkdir -p /opt/data
EXPOSE 10000
ENTRYPOINT ["/entrypoint.sh"]
