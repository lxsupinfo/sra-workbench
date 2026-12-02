ARG SRA_BASE_IMAGE=sra-workbench-approved-base:latest
FROM ${SRA_BASE_IMAGE} AS workbench
WORKDIR /app
COPY sra /app/sra
COPY data /app/data
COPY static /app/static
COPY docs/report-style /app/docs/report-style
COPY network-lockdown.sh /app/network-lockdown.sh
RUN install -d -m 0700 -o 10001 -g 10001 /var/lib/sra && chmod 0555 /app/network-lockdown.sh
ENV PYTHONDONTWRITEBYTECODE=1 SRA_DB=/var/lib/sra/assessments.sqlite
USER 10001:10001
EXPOSE 8765
ENTRYPOINT ["python", "-m", "sra"]
CMD ["serve", "--container"]

FROM workbench AS workbench-tools
USER root
RUN --mount=type=bind,from=threat_wheels,target=/wheels,readonly \
    python -m pip install --no-index --no-cache-dir --find-links=/wheels threat-designer-cli==0.9.2
USER 10001:10001

FROM workbench AS standard
