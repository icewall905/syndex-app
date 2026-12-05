FROM python:3.12-alpine
# openssh-client: the read-only SSH executor reaches agents' hosts through the jumphost gate
RUN apk add --no-cache openssh-client \
    && pip install --no-cache-dir 'psycopg[binary]==3.2.13' \
    && python -c 'import psycopg'
