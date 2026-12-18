#!/bin/sh
# Alertmanager cannot read environment variables in its configuration, so this picks the file:
# Slack when SLACK_WEBHOOK_URL is set, otherwise no receiver. The URL goes to a file on tmpfs only.
set -eu
case "${SLACK_WEBHOOK_URL:-}" in
  https://hooks.slack.com/*)
    printf %s "$SLACK_WEBHOOK_URL" > /tmp/slack_webhook_url
    chmod 600 /tmp/slack_webhook_url
    sed "s|__GRAFANA_URL__|${GRAFANA_URL:-http://localhost:3001}|g" /etc/alertmanager/alertmanager.yml > /tmp/alertmanager.yml
    echo "alertmanager: sending alerts to Slack" ;;
  "")
    cp /etc/alertmanager/alertmanager-no-slack.yml /tmp/alertmanager.yml
    echo "alertmanager: SLACK_WEBHOOK_URL is empty, alerts are not sent anywhere" ;;
  *)
    cp /etc/alertmanager/alertmanager-no-slack.yml /tmp/alertmanager.yml
    echo "alertmanager: SLACK_WEBHOOK_URL must start with https://hooks.slack.com/, alerts are not sent" ;;
esac
unset SLACK_WEBHOOK_URL
exec /bin/alertmanager --config.file=/tmp/alertmanager.yml --storage.path=/alertmanager \
  --web.external-url="${ALERTMANAGER_URL:-http://localhost:9093}"
