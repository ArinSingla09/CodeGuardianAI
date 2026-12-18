#!/usr/bin/env bash
# One-shot set-up of the monitoring stack. Safe to run again: every step is idempotent.
#   Elasticsearch: kibana_system password, least-privilege roles and users, 30-day retention, index template
#   Kibana:        data view, saved searches and the logs dashboard (monitoring/elk/kibana/saved_objects.ndjson)
#   Grafana:       a read-only "reviewer" account (guide Phase 16 step 6)
# Ends by proving that the reviewer can open every dashboard and cannot change one.
set -euo pipefail

ES=http://elasticsearch:9200
KB=http://kibana:5601
GF=http://grafana:3000
DIR=/setup
EAUTH="elastic:${ELASTIC_PASSWORD}"

say() { printf '[setup] %s\n' "$*"; }
# curl wrapper: prints the body, fails on HTTP >= 400 unless the code is listed in $OK.
call() {
  local out code
  out=$(mktemp)
  code=$(curl -s -o "$out" -w '%{http_code}' "$@")
  if [[ "$code" -ge 400 && ! " ${OK:-} " =~ " $code " ]]; then
    say "HTTP $code for: ${*: -1}"; cat "$out"; echo; rm -f "$out"; return 1
  fi
  cat "$out"; rm -f "$out"
}
wait_for() {  # url, auth, what
  for _ in $(seq 1 120); do
    if curl -s -u "$2" "$1" | grep -q "$3"; then return 0; fi
    sleep 5
  done
  say "gave up waiting for $1"; return 1
}

say "waiting for Elasticsearch"
wait_for "$ES/_cluster/health" "$EAUTH" '"status":"\(green\|yellow\)"'

say "kibana_system password"
call -u "$EAUTH" -X POST "$ES/_security/user/kibana_system/_password" -H 'Content-Type: application/json' \
  -d "{\"password\":\"${KIBANA_SYSTEM_PASSWORD}\"}" >/dev/null

say "roles: writer for Logstash, reader for Grafana"
call -u "$EAUTH" -X PUT "$ES/_security/role/codeguardian_logs_writer" -H 'Content-Type: application/json' -d '{
  "cluster": ["monitor"],
  "indices": [{"names": ["codeguardian-logs-*"], "privileges": ["create_index", "create_doc", "write", "view_index_metadata"]}]
}' >/dev/null
call -u "$EAUTH" -X PUT "$ES/_security/role/codeguardian_logs_reader" -H 'Content-Type: application/json' -d '{
  "cluster": ["monitor"],
  "indices": [{"names": ["codeguardian-logs-*"], "privileges": ["read", "view_index_metadata"]}]
}' >/dev/null
# Kibana viewer limited to the CodeGuardian logs: read-only Discover and Dashboards.
call -u "$EAUTH" -X PUT "$ES/_security/role/codeguardian_reviewer" -H 'Content-Type: application/json' -d '{
  "indices": [{"names": ["codeguardian-logs-*"], "privileges": ["read", "view_index_metadata"]}],
  "applications": [{"application": "kibana-.kibana", "privileges": ["feature_discover.read", "feature_dashboard.read"], "resources": ["*"]}]
}' >/dev/null

say "users"
user() {  # name, password, role
  call -u "$EAUTH" -X PUT "$ES/_security/user/$1" -H 'Content-Type: application/json' \
    -d "{\"password\":\"$2\",\"roles\":[\"$3\"]}" >/dev/null
}
user "${LOGSTASH_WRITER_USER}" "${LOGSTASH_WRITER_PASSWORD}" codeguardian_logs_writer
user grafana_reader "${GRAFANA_ES_PASSWORD}" codeguardian_logs_reader
user reviewer "${REVIEWER_PASSWORD}" codeguardian_reviewer

say "30-day retention and index template"
call -u "$EAUTH" -X PUT "$ES/_ilm/policy/codeguardian-logs" -H 'Content-Type: application/json' \
  --data-binary "@$DIR/elasticsearch/ilm-policy.json" >/dev/null
call -u "$EAUTH" -X PUT "$ES/_index_template/codeguardian-logs" -H 'Content-Type: application/json' \
  --data-binary "@$DIR/elasticsearch/index-template.json" >/dev/null

say "waiting for Kibana"
wait_for "$KB/api/status" "$EAUTH" '"level":"available"'
say "Kibana saved objects"
call -u "$EAUTH" -X POST "$KB/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: setup' \
  -F "file=@$DIR/kibana/saved_objects.ndjson" | grep -q '"success":true' || { say "Kibana import failed"; exit 1; }

say "waiting for Grafana"
GAUTH="admin:${GRAFANA_PASSWORD}"
wait_for "$GF/api/health" "$GAUTH" '"database"'
say "Grafana reviewer (Viewer role)"
OK="412" call -u "$GAUTH" -X POST "$GF/api/admin/users" -H 'Content-Type: application/json' \
  -d "{\"name\":\"Reviewer\",\"login\":\"reviewer\",\"password\":\"${REVIEWER_PASSWORD}\"}" >/dev/null
ID=$(call -u "$GAUTH" "$GF/api/users/lookup?loginOrEmail=reviewer" | sed -E 's/.*"id":([0-9]+).*/\1/')
call -u "$GAUTH" -X PATCH "$GF/api/org/users/$ID" -H 'Content-Type: application/json' -d '{"role":"Viewer"}' >/dev/null

say "checking the reviewer is read-only"
RAUTH="reviewer:${REVIEWER_PASSWORD}"
UIDS=$(call -u "$RAUTH" "$GF/api/search?tag=codeguardian&type=dash-db" | grep -o '"uid":"[^"]*"' | cut -d'"' -f4)
N=0
for uid in $UIDS; do
  call -u "$RAUTH" "$GF/api/dashboards/uid/$uid" >/dev/null && N=$((N + 1))
done
[[ "$N" -ge 5 ]] || { say "reviewer sees $N Grafana dashboards, expected 5"; exit 1; }
CODE=$(curl -s -o /dev/null -w '%{http_code}' -u "$RAUTH" -X POST "$GF/api/dashboards/db" \
  -H 'Content-Type: application/json' -d '{"dashboard":{"title":"should not save"},"overwrite":false}')
[[ "$CODE" == 403 ]] || { say "Grafana reviewer could save a dashboard (HTTP $CODE)"; exit 1; }
call -u "$RAUTH" "$KB/api/saved_objects/_find?type=dashboard" | grep -q 'CodeGuardian' \
  || { say "Kibana reviewer cannot see the dashboard"; exit 1; }
CODE=$(curl -s -o /dev/null -w '%{http_code}' -u "$RAUTH" -X POST "$KB/api/saved_objects/dashboard" \
  -H 'kbn-xsrf: setup' -H 'Content-Type: application/json' -d '{"attributes":{"title":"should not save"}}')
[[ "$CODE" == 403 ]] || { say "Kibana reviewer could save a dashboard (HTTP $CODE)"; exit 1; }
say "reviewer opens $N Grafana dashboards and the Kibana dashboard, and cannot save either: OK"
say "done"
