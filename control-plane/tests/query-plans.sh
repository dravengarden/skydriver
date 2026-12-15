#!/usr/bin/env bash
set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
state_directory=$(mktemp -d)

cleanup() {
  rm -rf "$state_directory"
}
trap cleanup EXIT

database_path="$state_directory/query-plans.sqlite"
for migration in "$repository_root"/control-plane/migrations/*.sql; do
  sqlite3 -bail "$database_path" <"$migration"
done

assert_uses_index() {
  local label=$1
  local index=$2
  local query=$3
  local plan
  plan=$(sqlite3 -batch -noheader "$database_path" "EXPLAIN QUERY PLAN $query")
  if [[ $plan != *"$index"* ]]; then
    printf '%s\n' "$plan" >&2
    echo "$label does not use $index" >&2
    exit 1
  fi
}

# Exercise the actual maintenance statement so a missing filter before LIMIT
# cannot be masked by ON CONFLICT silently skipping the same batch every run.
enqueue_put_tasks=$(sed -n '/"INSERT INTO vfs_put_delete_tasks (/,/ON CONFLICT(id) DO NOTHING"/ {
  s/.*"INSERT/INSERT/
  s/",$//
  p
}' "$repository_root/control-plane/src/maintenance.rs")

batch_sizes=$(sqlite3 -bail :memory: <<SQL
CREATE TABLE driver_instances (id TEXT PRIMARY KEY, revision INTEGER);
CREATE TABLE vfs_put_intents (id TEXT PRIMARY KEY, driver_id TEXT, state TEXT, expires_at INTEGER);
CREATE TABLE vfs_put_upload_evidence (intent_id TEXT PRIMARY KEY, commit_sha256 TEXT, verified_at INTEGER);
CREATE TABLE vfs_put_receipts (intent_id TEXT PRIMARY KEY);
CREATE TABLE vfs_put_delete_tasks (
  id TEXT PRIMARY KEY, driver_revision INTEGER, evidence_sha256 TEXT,
  delete_after INTEGER, created_at INTEGER, updated_at INTEGER
);
INSERT INTO driver_instances VALUES ('driver', 1);
WITH RECURSIVE ids(n) AS (VALUES (1) UNION ALL SELECT n + 1 FROM ids WHERE n < 251)
INSERT INTO vfs_put_intents
SELECT n, 'driver', CASE WHEN n % 2 THEN 'expired' ELSE 'abandoned' END, n FROM ids;
INSERT INTO vfs_put_upload_evidence SELECT id, 'digest', 1 FROM vfs_put_intents;

.parameter set ?1 86400
.parameter set ?2 1000
.parameter set ?3 250
$enqueue_put_tasks;
SELECT changes();
$enqueue_put_tasks;
SELECT changes();
SQL
)
if [[ $batch_sizes != $'250\n1' ]]; then
  echo "expected put cleanup batches of 250 and 1, got $batch_sizes" >&2
  exit 1
fi

assert_uses_index put-cleanup-enqueue \
  "SEARCH vfs_put_delete_tasks USING COVERING INDEX sqlite_autoindex_vfs_put_delete_tasks_1 (id=?)" \
  "$enqueue_put_tasks"

# Operator Activity must not scan retained terminal history.
assert_uses_index activity-upload idx_vfs_put_intents_expiry \
  "SELECT id FROM vfs_put_intents
   WHERE state = 'prepared' AND expires_at > 1
   ORDER BY created_at DESC, id LIMIT 100"

assert_uses_index activity-download idx_vfs_read_leases_expiry \
  "SELECT lease.id FROM vfs_read_leases AS lease
   JOIN vfs_locations AS location ON location.id = lease.location_id
   WHERE lease.completed_at IS NULL AND lease.expires_at > 1
   ORDER BY lease.created_at DESC, lease.id LIMIT 100"

assert_uses_index activity-location-delete idx_vfs_location_delete_tasks_claim \
  "SELECT id FROM vfs_location_delete_tasks
   WHERE state IN ('pending', 'claimed', 'retry', 'blocked')
   ORDER BY updated_at DESC, id LIMIT 100"

assert_uses_index activity-catalog-materialization idx_vfs_catalog_outbox_claimable \
  "SELECT outbox.revision_id FROM vfs_catalog_outbox AS outbox
   JOIN vfs_catalog_revisions AS revision ON revision.id = outbox.revision_id
   JOIN vfs_catalog_mutation_heads AS head
     ON head.filesystem_id = revision.filesystem_id
    AND head.revision_id = revision.id
   WHERE outbox.state IN ('pending', 'claimed')
   ORDER BY outbox.updated_at DESC, outbox.revision_id LIMIT 100"

assert_uses_index activity-put-cleanup idx_vfs_put_delete_tasks_claimable \
  "SELECT task.id FROM vfs_put_delete_tasks AS task
   JOIN vfs_put_intents AS intent ON intent.id = task.id
   WHERE task.state IN ('pending', 'claimed', 'failed')
   ORDER BY task.updated_at DESC, task.id LIMIT 100"

assert_uses_index activity-r2-cleanup idx_vfs_r2_cleanup_activity \
  "SELECT task.intent_id FROM vfs_r2_upload_cleanup_tasks AS task
   CROSS JOIN vfs_put_intents AS intent ON intent.id = task.intent_id
   WHERE task.state IN ('active', 'cleaning', 'failed')
     AND (task.state IN ('cleaning', 'failed')
          OR intent.state IN ('expired', 'abandoned'))
   ORDER BY task.updated_at DESC, task.intent_id LIMIT 100"

assert_uses_index activity-credential-refresh idx_driver_credential_refreshes_activity \
  "SELECT credential_id FROM driver_credential_refreshes
   WHERE state IN ('claimed', 'retry', 'reauth_required')
   ORDER BY updated_at DESC, credential_id LIMIT 100"

assert_uses_index management-event-page "USING INTEGER PRIMARY KEY" \
  "SELECT id, event_kind FROM vfs_audit_events
   WHERE id > 1 AND id <= 1000
   ORDER BY id LIMIT 101"

assert_uses_index management-recent-event-page "USING INTEGER PRIMARY KEY" \
  "SELECT id, event_kind FROM vfs_audit_events
   WHERE id < 1000
   ORDER BY id DESC LIMIT 101"

assert_uses_index management-token-picker idx_vfs_token_metadata_picker \
  "SELECT token_id, label FROM vfs_token_metadata
   WHERE lower(label) > lower('release')
   ORDER BY lower(label), token_id LIMIT 51"

assert_uses_index management-directory-picker idx_vfs_directories_picker \
  "SELECT id, name FROM vfs_directories
   WHERE state = 'active' AND lower(name) > lower('market')
   ORDER BY lower(name), id LIMIT 51"

assert_uses_index management-directory-entry-page idx_vfs_directory_entries_management_page \
  "SELECT name, kind FROM vfs_directory_entries
   WHERE directory_id = 'directory-a'
     AND (kind > 'directory' OR (kind = 'directory' AND name > 'archive'))
   ORDER BY kind, name LIMIT 101"

# Cron retention and claim loops are bounded only when their deadline indexes
# remain usable by the exact production predicates.
assert_uses_index read-lease-retirement idx_vfs_read_leases_retirement \
  "SELECT id FROM vfs_read_leases
   WHERE COALESCE(completed_at, expires_at) <= 1
   ORDER BY COALESCE(completed_at, expires_at), id LIMIT 1000"

assert_uses_index auth-rate-limit-retirement idx_operator_auth_rate_limits_retirement \
  "SELECT scope, subject FROM operator_auth_rate_limits
   WHERE updated_at <= 1
   ORDER BY updated_at, scope, subject LIMIT 500"

# Transfer observability is sampled, but its rollups are still a write-heavy
# path. Keep exactly one history index and prove that both UI reads and bounded
# retirement avoid table scans before accepting a migration.
assert_uses_index transfer-metrics-history idx_vfs_transfer_metrics_scope_day \
  "SELECT day, direction, weighted_bytes, weighted_provider_ms
   FROM vfs_transfer_daily_metrics
   WHERE scope_kind = 'driver' AND scope_id = 'driver-a' AND day >= 1
   ORDER BY direction, day"

assert_uses_index transfer-metrics-retirement "USING PRIMARY KEY" \
  "SELECT day, scope_kind, scope_id, direction
   FROM vfs_transfer_daily_metrics
   WHERE day < 1
   ORDER BY day, scope_kind, scope_id, direction LIMIT 1000"

assert_uses_index transfer-analytics-driver idx_vfs_transfer_hourly_driver_bucket \
  "SELECT bucket, direction, weighted_bytes
   FROM vfs_transfer_hourly_analytics
   WHERE driver_id = 'driver-a' AND bucket >= 3600 AND bucket <= 7200
   ORDER BY bucket"

assert_uses_index transfer-analytics-token idx_vfs_transfer_hourly_token_bucket \
  "SELECT bucket, direction, weighted_bytes
   FROM vfs_transfer_hourly_analytics
   WHERE token_id = 'token-a' AND bucket >= 3600 AND bucket <= 7200
   ORDER BY bucket"

assert_uses_index transfer-analytics-directory idx_vfs_transfer_daily_directory_bucket \
  "SELECT bucket, direction, weighted_bytes
   FROM vfs_transfer_daily_analytics
   WHERE directory_id = 'directory-a' AND bucket >= 86400
   ORDER BY bucket"

assert_uses_index transfer-analytics-hourly-retirement "USING PRIMARY KEY" \
  "SELECT bucket, driver_id, token_id, directory_id, direction
   FROM vfs_transfer_hourly_analytics
   WHERE bucket < 3600
   ORDER BY bucket, driver_id, token_id, directory_id, direction LIMIT 1000"

assert_uses_index transfer-analytics-daily-retirement "USING PRIMARY KEY" \
  "SELECT bucket, driver_id, token_id, directory_id, direction
   FROM vfs_transfer_daily_analytics
   WHERE bucket < 86400
   ORDER BY bucket, driver_id, token_id, directory_id, direction LIMIT 1000"

assert_uses_index transfer-receipt-retirement idx_vfs_transfer_metric_receipts_retirement \
  "SELECT operation_id FROM vfs_transfer_metric_receipts
   WHERE recorded_at < 1
   ORDER BY recorded_at, operation_id LIMIT 1000"

assert_uses_index access-audit-retirement idx_vfs_audit_transfer_retirement \
  "SELECT id FROM vfs_audit_events
   WHERE event_kind IN ('download_planned', 'upload_committed') AND created_at < 1
   ORDER BY created_at, id LIMIT 1000"

assert_uses_index r2-cleanup-retirement idx_vfs_r2_cleanup_evidence_retirement \
  "SELECT intent_id FROM vfs_r2_upload_cleanup_tasks
   WHERE state IN ('cleaned', 'superseded') AND completed_at <= 1
   ORDER BY completed_at, intent_id LIMIT 250"

assert_uses_index credential-refresh-claim idx_driver_credential_refreshes_claimable \
  "SELECT driver_id FROM driver_credential_refreshes
   WHERE state IN ('ready', 'retry', 'claimed')
     AND (NULL IS NULL OR driver_id = NULL)
     AND ((state = 'ready' AND refresh_after <= 1)
       OR (state = 'retry' AND retry_at <= 1)
       OR (state = 'claimed' AND lease_expires_at <= 1))
   ORDER BY COALESCE(retry_at, refresh_after), driver_id LIMIT 1"

assert_uses_index provider-inventory-due vfs_provider_inventory_due \
  "SELECT driver.id FROM vfs_provider_inventory_state AS state
       INDEXED BY vfs_provider_inventory_due
   JOIN driver_instances AS driver ON driver.id = state.driver_id
   WHERE driver.enabled = 1 AND driver.retired_at IS NULL
     AND driver.kind IN ('r2/v1', 'aliyundrive-open/v2')
     AND state.state IN ('idle', 'scanning', 'complete', 'error')
     AND state.next_scan_at IS NOT NULL AND state.next_scan_at <= 1
   ORDER BY state.next_scan_at, driver.id LIMIT 1"

assert_uses_index provider-quarantine-driver vfs_provider_quarantine_by_driver_state \
  "SELECT storage_key FROM vfs_provider_quarantine
   WHERE driver_id = 'r2-default' AND state = 'observed'
   ORDER BY last_seen_at, storage_key LIMIT 100"

assert_uses_index provider-quarantine-convergence vfs_provider_quarantine_by_driver_generation \
  "SELECT storage_key FROM vfs_provider_quarantine
   WHERE driver_id = 'r2-default' AND state = 'observed'
     AND last_seen_generation < 2"

assert_uses_index provider-quarantine-retirement vfs_provider_quarantine_by_state_seen \
  "SELECT driver_id, storage_key FROM vfs_provider_quarantine
   WHERE state = 'resolved' AND resolved_at <= 1
   ORDER BY last_seen_at, driver_id, storage_key LIMIT 500"

assert_uses_index group-membership-principal vfs_group_members_by_principal_group \
  "SELECT group_id FROM vfs_group_members
   WHERE principal_id = '00000000000000000000000000000001'
   ORDER BY group_id"

assert_uses_index directory-effective-driver unique_active_vfs_directory_driver_priority \
  "SELECT driver_id FROM vfs_directory_drivers
   WHERE directory_id = '00000000000000000000000000000001'
     AND state = 'active'"

assert_uses_index driver-mounts idx_vfs_directory_mounts_driver \
  "SELECT directory_id FROM vfs_directory_mounts
   WHERE driver_id = 'r2-default'
   ORDER BY directory_id"

assert_uses_index catalog-outbox-claim idx_vfs_catalog_outbox_claimable \
  "SELECT outbox.revision_id FROM vfs_catalog_outbox AS outbox
       INDEXED BY idx_vfs_catalog_outbox_claimable
   JOIN vfs_catalog_revisions AS revision ON revision.id = outbox.revision_id
   JOIN vfs_catalog_mutation_heads AS head
     ON head.filesystem_id = revision.filesystem_id
    AND head.revision_id = revision.id
   WHERE revision.state = 'pending'
     AND outbox.state != 'done'
     AND outbox.state IN ('pending', 'claimed')
     AND NOT EXISTS (
       SELECT 1 FROM vfs_catalog_revision_collapses AS collapse
       WHERE collapse.revision_id = revision.id
     )
     AND ((outbox.state = 'pending'
          AND (outbox.retry_at IS NULL OR outbox.retry_at <= 1))
       OR (outbox.state = 'claimed' AND outbox.lease_expires_at <= 1))
   ORDER BY COALESCE(outbox.retry_at, outbox.updated_at), outbox.revision_id LIMIT 1"

assert_uses_index location-tombstone-queue idx_vfs_locations_tombstone_deadline \
  "SELECT location.id FROM vfs_locations AS location
   JOIN driver_instances AS driver ON driver.id = location.driver_id
   WHERE location.state = 'tombstoned' AND location.delete_after IS NOT NULL
     AND NOT EXISTS (
       SELECT 1 FROM vfs_location_delete_tasks AS task
       WHERE task.id = location.id
     )
   ORDER BY location.delete_after, location.id LIMIT 100"

assert_uses_index location-delete-claim idx_vfs_location_delete_tasks_claim \
  "SELECT id FROM vfs_location_delete_tasks
   WHERE (state = 'pending' AND delete_after <= 1)
      OR (state = 'retry' AND retry_at <= 1)
      OR (state = 'claimed' AND lease_expires_at <= 1)
   ORDER BY COALESCE(retry_at, delete_after), id LIMIT 1"

assert_uses_index put-cleanup-claim idx_vfs_put_delete_tasks_server_claim \
  "SELECT id FROM vfs_put_delete_tasks
       INDEXED BY idx_vfs_put_delete_tasks_server_claim
   WHERE server_blocked_at IS NULL
     AND state IN ('pending', 'claimed', 'failed')
     AND ((state = 'pending' AND delete_after <= 1)
       OR (state = 'failed' AND retry_at <= 1)
       OR (state = 'claimed' AND lease_expires_at <= 1))
   ORDER BY COALESCE(retry_at, delete_after), id LIMIT 1"

assert_uses_index r2-upload-cleanup-claim idx_vfs_r2_cleanup_claim \
  "SELECT intent_id FROM vfs_r2_upload_cleanup_tasks
       INDEXED BY idx_vfs_r2_cleanup_claim
   WHERE state IN ('active', 'cleaning', 'failed')
     AND (state = 'active'
       OR (state = 'failed' AND retry_at <= 1)
       OR (state = 'cleaning' AND lease_expires_at <= 1))
   ORDER BY COALESCE(retry_at, lease_expires_at), intent_id LIMIT 1"

assert_uses_index unreachable-version-mark idx_vfs_versions_published_at \
  "SELECT id FROM safe_unreachable_vfs_locations
   WHERE published_at <= 1
   ORDER BY published_at, id LIMIT 100"
