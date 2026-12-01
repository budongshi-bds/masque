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
