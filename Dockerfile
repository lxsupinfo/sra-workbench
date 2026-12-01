ARG SRA_BASE_IMAGE=sra-workbench-approved-base:latest
FROM ${SRA_BASE_IMAGE}
WORKDIR /app
COPY sra /app/sra
COPY data /app/data
COPY static /app/static
COPY network-lockdown.sh /app/network-lockdown.sh
RUN install -d -m 0700 -o 10001 -g 10001 /var/lib/sra && chmod 0555 /app/network-lockdown.sh
ENV PYTHONDONTWRITEBYTECODE=1 SRA_DB=/var/lib/sra/assessments.sqlite
USER 10001:10001
EXPOSE 8765
ENTRYPOINT ["python", "-m", "sra"]
CMD ["serve", "--container"]
