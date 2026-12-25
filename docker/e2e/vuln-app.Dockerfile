FROM node:24-alpine
WORKDIR /app
COPY scripts/vuln-app.mjs ./vuln-app.mjs
ENV SECUSCAN_VULN_APP_HOST=0.0.0.0
USER node
EXPOSE 8899
CMD ["node", "./vuln-app.mjs"]
