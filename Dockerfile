# SONDA — Ubuntu 26.04 + Node.js 24 (netestat local; verificat în CI)
FROM ubuntu:26.04
ENV DEBIAN_FRONTEND=noninteractive NODE_ENV=production
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
 && curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
 && apt-get install -y --no-install-recommends nodejs && rm -rf /var/lib/apt/lists/*
# Randare JavaScript (opțional): docker build --build-arg WITH_CHROME=1 .
ARG WITH_CHROME=0
RUN if [ "$WITH_CHROME" = "1" ]; then \
      curl -fsSL https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /usr/share/keyrings/google.gpg \
   && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google.gpg] https://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list \
   && apt-get update && apt-get install -y --no-install-recommends google-chrome-stable && rm -rf /var/lib/apt/lists/* ; fi
WORKDIR /app
COPY package.json LICENSE README.md ./
COPY src ./src
COPY public ./public
RUN useradd -r -u 10001 sonda && mkdir /data && chown sonda /data
USER sonda
ENV SONDA_CHROME_NO_SANDBOX=1 SONDA_ISOLATE=1 HOST=0.0.0.0 PORT=8787 SONDA_DB=/data/sonda.db
VOLUME /data
EXPOSE 8787
HEALTHCHECK CMD node -e "fetch('http://127.0.0.1:8787/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "src/server.js"]
