use masque_production_proofs::concurrency;

#[test]
fn routing_publication() {
    concurrency::routing_publication(false);
}

#[test]
fn migration_accounting() {
    concurrency::migration_accounting(false);
}

#[test]
fn routing_publication_after_delta_eviction() {
    concurrency::routing_publication(true);
}

#[test]
fn migration_accounting_same_bucket() {
    concurrency::migration_accounting(true);
}

#[test]
fn account_tunnel_quota_concurrency_cap_1() {
    concurrency::account_tunnel_quota_concurrency(1);
}

#[test]
fn account_tunnel_quota_concurrency_cap_2() {
    concurrency::account_tunnel_quota_concurrency(2);
}

#[test]
fn account_tunnel_quota_shared_account_id_concurrency() {
    concurrency::account_tunnel_quota_shared_account_id_concurrency(2);
}

#[test]
fn h2_ip_fin_drains_ptb_control_closed_first() {
    concurrency::h2_ip_fin_drains_accepted_ptb_before_close(true);
}

#[test]
fn h2_ip_fin_drains_ptb_ptb_closed_first() {
    concurrency::h2_ip_fin_drains_accepted_ptb_before_close(false);
}
