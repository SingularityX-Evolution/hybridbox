package control

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/testutil/pgtest"
)

func TestPostgresSchema(t *testing.T) {
	config := pgtest.New(t)
	for _, phase := range []string{"cold", "reopen"} {
		t.Run(phase, func(t *testing.T) {
			st, err := openPostgresChecked(t.Context(), config, func(db *storeDB) error {
				if phase == "cold" {
					var count int
					if err := db.QueryRow("SELECT count(*) FROM pg_tables WHERE schemaname=current_schema()").Scan(&count); err != nil || count != 0 {
						return fmt.Errorf("expected empty database, tables=%d err=%v", count, err)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer st.close()
			var version, count int
			if err := st.db.QueryRow("SELECT min(version),count(*) FROM control_schema").Scan(&version, &count); err != nil || count != 1 || version != 3 {
				t.Fatal("schema marker", version, count, err)
			}
			assertPostgresIndexes(t, st.db)
		})
	}
}

func assertPostgresIndexes(t *testing.T, db *storeDB) {
	t.Helper()
	want := map[string]string{
		"control_schema_pkey": "version", "control_identity_pkey": "name", "objects_pkey": "kind,id",
		"enrollments_pkey": "hash", "idempotency_pkey": "actor,scope,key", "settings_pkey": "key", "audit_pkey": "seq",
	}
	for _, table := range schemaTables {
		want[table.name+"_pkey"] = table.primary
		if table.unique != "" {
			want[table.name+"_key"] = table.unique
		}
		if table.index != "" {
			want["idx_"+table.name] = table.index
		}
		if table.secondIndex != "" {
			want["idx_"+table.name+"_2"] = table.secondIndex
		}
	}
	rows, err := db.Query(`SELECT t.relname, i.relname, x.indisprimary, x.indisunique,
		string_agg(a.attname, ',' ORDER BY k.ord)
		FROM pg_index x JOIN pg_class t ON t.oid=x.indrelid JOIN pg_class i ON i.oid=x.indexrelid
		CROSS JOIN LATERAL unnest(x.indkey) WITH ORDINALITY AS k(num,ord)
		JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=k.num
		WHERE t.relnamespace=current_schema()::regnamespace AND x.indisvalid AND x.indpred IS NULL
		GROUP BY t.relname,i.relname,x.indisprimary,x.indisunique`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var table, name, cols string
		var primary, unique bool
		if err := rows.Scan(&table, &name, &primary, &unique, &cols); err != nil {
			t.Fatal(err)
		}
		if primary {
			name = table + "_pkey"
		} else if unique {
			name = table + "_key"
		}
		if want[name] != cols {
			t.Errorf("%s index %s (%s), want (%s)", table, name, cols, want[name])
		}
		delete(want, name)
	}
	if err := rows.Err(); err != nil || len(want) != 0 {
		t.Fatalf("missing indexes %v, err=%v", want, err)
	}
}

// Reuse the full HTTP and mTLS scenarios. newFixture supplies one private
// PostgreSQL database per fixture, retained through all restarts in a case.
func TestPostgresLifecycle(t *testing.T) {
	if os.Getenv("POSTGRES_DSN") == "" {
		t.Skip("set POSTGRES_DSN for the PostgreSQL 17 integration suite")
	}
	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"ComponentStatus", TestComponentStatusLifecycle},
		{"PlannedRelease", TestPlannedRelease},
		{"HandoverProbe", TestHandoverProbe},
		{"HandoverProbeConcurrency", TestHandoverProbeConcurrency},
		{"HandoverRecoveryProbe", TestHandoverRecoveryProbe},
		{"HandoverCooldown", TestHandoverCooldown},
		{"PlannedReleaseSandboxFence", TestPlannedReleaseSandboxFence},
		{"HandoverLifecycleOnly", TestHandoverLifecycleOnly},
		{"WorkspaceCreation", TestWorkspaceCreation},
		{"MemberProfilesFromVerifiedClaims", TestMemberProfilesFromVerifiedClaims},
		{"ProjectInviteLifecycle", TestProjectInviteLifecycle},
		{"InviteLastUseIsAtomic", TestInviteLastUseIsAtomic},
		{"TenantRegistration", TestTenantRegistrationModes},
		{"RegistrationAdmission", TestRegistrationAdmission},
		{"RegistrationEligibility", TestRegistrationEligibility},
		{"SandboxCreateEligibility", TestSandboxCreateEligibility},
		{"OpenRegistrationCapacity", TestOpenRegistrationCapacity},
		{"SandboxCreateAdmission", TestSandboxCreateAdmission},
		{"SandboxCreateRate", TestSandboxCreateRate},
		{"TenantMembership", TestTenantDirectoryMembershipAndRestart},
		{"TenantIsolation", TestTenantResourceIsolation},
		{"TenantDemotion", TestTenantDemotionRevokesBeforePoll},
		{"TenantDisable", TestTenantDisableRevokesWorkloadsAndGrants},
		{"ConcurrentQuota", TestTenantConcurrentQuota},
		{"QuotaAtomicDenial", TestTenantQuotaScopesAndAtomicDenial},
		{"QuotaTransientAbsentNoDoubleSpend", TestTenantTransientAbsentPreservesPendingReservationAgainstDoubleSpend},
		{"QuotaRevokedNodeRestart", TestTenantRevokedNodeDoesNotResurrectQuotaAcrossRestarts},
		{"QuotaStoppedLateRunning", TestTenantStoppedSameRevisionLateRunningObservationDoesNotResurrectQuota},
		{"QuotaHeartbeatBatchQueries", TestTenantHeartbeatQuotaBatchQueryCount},
		{"ConcurrentLedger", concurrentLedger},
		{"MeteringWindow", TestMeteringWindowLifecycleReplayAndSubsecondPrecision},
		{"MeteringAdjustments", TestMeteringAPISummaryLedgerAdjustmentsAndIsolation},
		{"MeteringIsolation", TestMeteringCrossProjectOrgBalanceIsolationAndHeadroom},
		{"RelayReports", TestMeteringRelayReportsAuthAndIdempotency},
		{"RelayReplay", TestMeteringRelayConcurrentReplayAndRestart},
		{"VolumeDefaultObjects", TestVolumeDefaultObjects},
		{"VolumeSnapshotDefaults", TestVolumeSnapshotDefaults},
		{"VolumeInitializationAuthority", TestVolumeInitializationAuthority},
		{"VolumePrivateConfiguration", TestVolumePrivateConfiguration},
		{"VolumeViewerAndBounds", TestVolumeViewerAndBounds},
		{"VolumeLeases", TestVolumeLeases},
		{"VolumeClaimContention", TestVolumeClaimContention},
		{"VolumeIsolation", TestVolumeIsolation},
		{"VolumeColdWake", TestVolumeColdWake},
		{"CapsuleColdBinding", TestCapsuleColdBinding},
		{"VolumeSandboxHandoff", TestVolumeSandboxHandoff},
		{"VolumeReservationCleanup", TestVolumeReservationCleanup},
		{"StorageProfiles", TestTypedStorageProfileAPIAndSecretOwnership},
		{"StorageMarketplace", TestStorageMarketplace},
		{"ManagedStorageLifecycle", TestManagedStorageLifecycle},
		{"ManagedStorageDelivery", TestManagedStorageDelivery},
		{"ManagedStorageStartup", TestManagedStorageStartup},
		{"StorageProfileTenantNames", TestStorageProfileTenantNames},
		{"StorageLegacy", TestStorageProfileLegacyCompatibilityAndFailClosedValidation},
		{"StorageReplay", TestStorageLegacyReplayAndCatalog},
		{"StorageDeletion", TestStorageDeleteLifecycle},
		{"StorageMiBSeconds", TestSnapshotPeriodicStorageMeteringBeforeDelete},
		{"CreatorScope", TestEgressCreatorPolicyScope},
		{"EgressOwnerExceptionAndStoppedMigration", TestEgressOwnerExceptionAndStoppedMigration},
		{"CreatorGrant", TestEgressEncryptedRevocationAndDaemonKill},
		{"EgressSession", TestCreatorSessionKill},
		{"EgressWAN", TestCreatorWANSession},
		{"CreatorRevoke", TestEgressOperatorNodeRevokePublishesOnlyLiveProjectGrants},
		{"WarmPool", TestWarmPoolRouteIsolationAndPersistence},
		{"SnapshotCRUD", TestSnapshotPermissionsActiveRestore409AndGC},
		{"SnapshotPrefix", TestSnapshotSQLPrefixIsolation},
		{"SnapshotPages", TestSnapshotPollingWithoutProgressExpiresAndRealProgressRenews},
		{"SnapshotParentPin", TestSnapshotIncrementalParentPinAndGCClaimRace},
		{"SnapshotGCReplay", TestSnapshotParentlessOfflineReplayRejectedAfterGCClaimAndDelete},
		{"SnapshotStaleAttempt", TestSnapshotStaleAttemptFailureDoesNotKillActiveRetry},
		{"SnapshotIsolation", TestSnapshotCrossProjectIsolationAndSharePermissions},
		{"SnapshotQuota", TestSnapshotStorageQuotaByteBoundariesAndConcurrentRelease},
		{"SnapshotQuotaRace", TestSnapshotConcurrentQuotaEnforcementAndCloseNoLeak},
		{"SnapshotQuotaRollback", TestSnapshotFinalStorageQuotaExceededFailsOperationAtomically},
		{"RestoreReservation", TestSnapshotRestoreTimeoutReleasesPendingRunQuotaOnly},
		{"RestoreConfirmation", TestSnapshotLateRestoreSuccessHeartbeatRejectedBeforeGC},
		{"RestoreExpiry", TestSnapshotRestoreTimeoutPollVsGCMatrix},
		{"SSHRestoreRetiresSessions", TestSSHRestoreRetiresSessions},
		{"SSHStoredAuthority", TestSSHStoredAuthority},
		{"SSHReportInvalidation", TestSSHReportInvalidation},
		{"SSHProjectLeaseInvalidation", TestSSHProjectLeaseInvalidation},
		{"SSHControlLifecycle", TestSSHControlLifecycle},
		{"SSHEventScope", TestSSHEventScope},
		{"SSHConfirmationBatch", TestSSHConfirmationBatch},
		{"SSHRevoke", TestSSHRevoke},
		{"SSHRelayAcrossRenewal", TestSSHRelayAcrossRenewal},
		{"PortForwardLifecycle", TestPortForwardLifecycleAndRenewal},
		{"CatalogListeningPorts", TestCatalogListeningPortsVisibilityAndCleanup},
		{"PortForwardLegacyConsistency", TestPortForwardLegacyServiceAndConnectReservedPortsConsistency},
		{"PortForwardDERPMetering", TestPortForwardDERPMeteringAttributionAndRenewalRecovery},
		{"PortForwardDERPRevokedRenewedOverlap", TestPortForwardDERPRevokedRenewedGrantOverlapConflict},
		{"NodeRevocationEvents", TestControlNodeEventsWakesImmediatelyOnRevocation},
		{"NodeRevocationEventsIsolation", TestControlNodeEventsIsolationLeaseRotationAndExpiredPruning},
		{"NodeRevokedGrantsTargetedLookup", TestControlNodeRevokedGrantsAvoidsFullGrantTableScan},
	} {
		t.Run(tc.name, tc.run)
	}
}

func concurrentLedger(t *testing.T) {
	f := newFixture(t, "operator")
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, 24)
	for i := range cap(results) {
		// Two identical submissions per entry against the same project balance.
		body := fmt.Sprintf(`{"idempotency_key":"adjust-concurrent-%d","subject":"bob","metric_kind":"vcpu_seconds","delta":7,"reason":"correction"}`, i/2)
		req := httptest.NewRequest("POST", "/v1/metering/adjustments", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+f.alice)
		req.Header.Set("Content-Type", "application/json")
		go func() {
			<-start
			w := httptest.NewRecorder()
			f.s.Handler().ServeHTTP(w, req)
			results <- w
		}()
	}
	close(start)
	created := 0
	for range cap(results) {
		w := <-results
		switch w.Code {
		case 201:
			created++
		case 200:
		default:
			t.Errorf("adjustment %d %s", w.Code, w.Body.String())
		}
	}
	if created != 12 {
		t.Fatalf("created %d entries, want 12", created)
	}
	tenantCount(t, f, "SELECT count(*) FROM metering_ledger WHERE project_id='poc'", 12)
	tenantCount(t, f, sqlSelectBalance, 84, "project", "poc", "vcpu_seconds")
	t.Log("24 concurrent adjustments, 12 ledger entries, 84 project vCPU seconds")
}
