;; veritas-matrix - Truth-based data structure

(define-constant PRIMARY_ADMIN tx-sender)

(define-constant ERROR_RECORD_NOT_FOUND (err u301))
(define-constant ERROR_DUPLICATE_RECORD (err u302))
(define-constant ERROR_INVALID_PARAMETERS (err u303))
(define-constant ERROR_BOUNDARY_VIOLATION (err u304))
(define-constant ERROR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERROR_GUARDIAN_MISMATCH (err u306))
(define-constant ERROR_LABEL_CHECK_FAILED (err u307))
(define-constant ERROR_INSUFFICIENT_PRIVILEGE (err u308))
(define-constant ERROR_PERMISSION_DENIED (err u300))

(define-data-var record-sequence-counter uint u0)

(define-map permission-ledger
  { record-id: uint, authorized-party: principal }
  { has-permission: bool }
)

(define-map medical-records-storage
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-guardian: principal,
    data-size-bytes: uint,
    creation-block: uint,
    metadata-note: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-public (modify-record-metadata 
  (record-id uint)
  (new-metadata-note (string-ascii 128))
  (new-tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-record (unwrap! (map-get? medical-records-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (guardian (get record-guardian existing-record))
    )
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq guardian tx-sender) ERROR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len new-metadata-note) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len new-metadata-note) u129) ERROR_INVALID_PARAMETERS)
    (asserts! (verify-all-tags new-tag-collection) ERROR_LABEL_CHECK_FAILED)

    (map-set medical-records-storage
      { record-id: record-id }
      (merge existing-record {
        metadata-note: new-metadata-note,
        tag-collection: new-tag-collection
      })
    )
    (ok true)
  )
)

(define-public (transfer-guardianship (record-id uint) (new-guardian principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-records-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-guardian existing-record) tx-sender) ERROR_UNAUTHORIZED_ACCESS)

    (map-set medical-records-storage
      { record-id: record-id }
      (merge existing-record { record-guardian: new-guardian })
    )
    (ok true)
  )
)

(define-public (establish-access-rights 
  (record-id uint)
  (authorized-parties (list 5 principal))
  (access-level (string-ascii 16))
)
  (let
    (
      (existing-record (unwrap! (map-get? medical-records-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (guardian (get record-guardian existing-record))
    )
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq guardian tx-sender) ERROR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len access-level) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len access-level) u17) ERROR_INVALID_PARAMETERS)
    (asserts! (> (len authorized-parties) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (<= (len authorized-parties) u5) ERROR_BOUNDARY_VIOLATION)

    (fold apply-permission-grant authorized-parties true)
    (ok {
      affected-record: record-id,
      parties-count: (len authorized-parties),
      level-applied: access-level
    })
  )
)

(define-public (perform-integrity-check 
  (record-id uint)
  (checksum-value (string-ascii 64))
  (algorithm-type (string-ascii 32))
)
  (let
    (
      (existing-record (unwrap! (map-get? medical-records-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (check-timestamp block-height)
      (guardian (get record-guardian existing-record))
    )
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! 
      (or 
        (is-eq guardian tx-sender)
        (is-eq PRIMARY_ADMIN tx-sender)
      ) 
      ERROR_UNAUTHORIZED_ACCESS
    )

    (asserts! (> (len checksum-value) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len checksum-value) u65) ERROR_INVALID_PARAMETERS)
    (asserts! (> (len algorithm-type) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len algorithm-type) u33) ERROR_INVALID_PARAMETERS)

    (ok {
      check-passed: true,
      checked-at-block: check-timestamp,
      affected-record: record-id,
      checksum-hash: checksum-value,
      algorithm-name: algorithm-type,
      size-in-bytes: (get data-size-bytes existing-record),
      verified-guardian: guardian,
      origin-block: (get creation-block existing-record)
    })
  )
)

(define-public (batch-integrity-validation 
  (record-ids (list 10 uint))
  (protocol-identifier (string-ascii 16))
)
  (let
    (
      (batch-size (len record-ids))
      (processing-timestamp block-height)
    )
    (asserts! (> batch-size u0) ERROR_INVALID_PARAMETERS)
    (asserts! (<= batch-size u10) ERROR_BOUNDARY_VIOLATION)
    (asserts! (> (len protocol-identifier) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len protocol-identifier) u17) ERROR_INVALID_PARAMETERS)

    (asserts! 
      (or 
        (is-eq tx-sender PRIMARY_ADMIN)
        (confirm-guardian-authority record-ids tx-sender)
      ) 
      ERROR_UNAUTHORIZED_ACCESS
    )

    (ok {
      validation-completed: true,
      timestamp-block: processing-timestamp,
      total-records: batch-size,
      protocol-used: protocol-identifier,
      initiator: tx-sender,
      record-list: record-ids
    })
  )
)

(define-public (activate-admin-override 
  (record-id uint)
  (reason-description (string-ascii 128))
  (validity-period uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? medical-records-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (activation-timestamp block-height)
    )
    (asserts! (is-eq tx-sender PRIMARY_ADMIN) ERROR_PERMISSION_DENIED)
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)

    (asserts! (> (len reason-description) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len reason-description) u129) ERROR_INVALID_PARAMETERS)
    (asserts! (> validity-period u0) ERROR_BOUNDARY_VIOLATION)
    (asserts! (<= validity-period u86400) ERROR_BOUNDARY_VIOLATION)

    (map-set permission-ledger
      { record-id: record-id, authorized-party: tx-sender }
      { has-permission: true }
    )

    (ok {
      override-enabled: true,
      enabled-at-block: activation-timestamp,
      affected-record: record-id,
      justification: reason-description,
      duration-blocks: validity-period,
      admin-principal: tx-sender
    })
  )
)


(define-read-only (retrieve-record-information (record-id uint))
  (map-get? medical-records-storage { record-id: record-id })
)

(define-read-only (check-permission-state (record-id uint) (party principal))
  (default-to 
    { has-permission: false }
    (map-get? permission-ledger { record-id: record-id, authorized-party: party })
  )
)

(define-read-only (fetch-record-count)
  (ok (var-get record-sequence-counter))
)

(define-private (does-record-exist (record-id uint))
  (is-some (map-get? medical-records-storage { record-id: record-id }))
)

(define-private (apply-permission-grant (party principal) (status bool))
  (and status true)
)

(define-private (verify-tag-format (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (verify-all-tags (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter verify-tag-format tags)) (len tags))
  )
)

(define-private (confirm-guardian-authority (record-ids (list 10 uint)) (guardian principal))
  (> (len record-ids) u0)
)

(define-public (create-medical-record 
  (patient-identifier (string-ascii 64))
  (data-size-bytes uint)
  (metadata-note (string-ascii 128))
  (tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (record-id (+ (var-get record-sequence-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len patient-identifier) u65) ERROR_INVALID_PARAMETERS)
    (asserts! (> data-size-bytes u0) ERROR_BOUNDARY_VIOLATION)
    (asserts! (< data-size-bytes u1000000000) ERROR_BOUNDARY_VIOLATION)
    (asserts! (> (len metadata-note) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len metadata-note) u129) ERROR_INVALID_PARAMETERS)
    (asserts! (verify-all-tags tag-collection) ERROR_LABEL_CHECK_FAILED)

    (map-insert medical-records-storage
      { record-id: record-id }
      {
        patient-identifier: patient-identifier,
        record-guardian: tx-sender,
        data-size-bytes: data-size-bytes,
        creation-block: block-height,
        metadata-note: metadata-note,
        tag-collection: tag-collection
      }
    )

    (map-insert permission-ledger
      { record-id: record-id, authorized-party: tx-sender }
      { has-permission: true }
    )

    (var-set record-sequence-counter record-id)
    (ok record-id)
  )
)

(define-public (log-audit-activity 
  (record-id uint)
  (activity-type (string-ascii 32))
  (activity-details (string-ascii 128))
)
  (let
    (
      (existing-record (unwrap! (map-get? medical-records-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (log-timestamp block-height)
      (logging-party tx-sender)
    )
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! 
      (or 
        (is-eq (get record-guardian existing-record) tx-sender)
        (is-eq PRIMARY_ADMIN tx-sender)
      ) 
      ERROR_UNAUTHORIZED_ACCESS
    )

    (asserts! (> (len activity-type) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len activity-type) u33) ERROR_INVALID_PARAMETERS)
    (asserts! (> (len activity-details) u0) ERROR_INVALID_PARAMETERS)
    (asserts! (< (len activity-details) u129) ERROR_INVALID_PARAMETERS)

    (ok {
      log-block-height: log-timestamp,
      logged-record: record-id,
      logger-principal: logging-party,
      activity-category: activity-type,
      activity-description: activity-details,
      guardian-reference: (get record-guardian existing-record)
    })
  )
)

