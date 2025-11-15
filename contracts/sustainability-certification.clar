(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_STANDARD_NOT_FOUND (err u101))
(define-constant ERR_CERT_NOT_FOUND (err u102))

(define-data-var admin principal tx-sender)

(define-map standards
  uint
  {
    code: (string-ascii 32),
    title: (string-ascii 64),
    version: (string-ascii 16)
  })

(define-data-var next-standard-id uint u1)

(define-map certification-bodies
  principal
  {
    name: (string-ascii 64),
    active: bool
  })

(define-map certifications
  uint
  {
    holder: principal,
    body: principal,
    standard-id: uint,
    issued-at: uint,
    valid: bool
  })

(define-data-var next-cert-id uint u1)

(define-map surveillance-records
  uint
  {
    cert-id: uint,
    auditor: principal,
    note: (string-utf8 256)
  })

(define-data-var next-surveillance-id uint u1)

(define-read-only (get-admin)
  (ok (var-get admin)))

(define-private (only-admin)
  (if (is-eq tx-sender (var-get admin))
      (ok true)
      ERR_UNAUTHORIZED))

(define-private (only-body (who principal))
  (match (map-get? certification-bodies who)
    body
      (if (get active body)
          (ok true)
          ERR_UNAUTHORIZED)
    ERR_UNAUTHORIZED))

(define-public (set-admin (new-admin principal))
  (begin
    (try! (only-admin))
    (var-set admin new-admin)
    (ok true)))

(define-public (register-standard
    (code (string-ascii 32))
    (title (string-ascii 64))
    (version (string-ascii 16)))
  (begin
    (try! (only-admin))
    (let ((id (var-get next-standard-id)))
      (begin
        (map-set standards
          id
          {
            code: code,
            title: title,
            version: version
          })
        (var-set next-standard-id (+ id u1))
        (ok id)))))

(define-read-only (get-standard (id uint))
  (map-get? standards id))

(define-public (register-body
    (who principal)
    (name (string-ascii 64)))
  (begin
    (try! (only-admin))
    (map-set certification-bodies
      who
      {
        name: name,
        active: true
      })
    (ok true)))

(define-public (deactivate-body (who principal))
  (begin
    (try! (only-admin))
    (match (map-get? certification-bodies who)
      body
        (begin
          (map-set certification-bodies
            who
            {
              name: (get name body),
              active: false
            })
          (ok true))
      ERR_UNAUTHORIZED)))

(define-public (issue-certification
    (holder principal)
    (standard-id uint)
    (issued-at uint))
  (begin
    (try! (only-body tx-sender))
    (match (map-get? standards standard-id)
      s
        (let ((id (var-get next-cert-id)))
          (begin
            (map-set certifications
              id
              {
                holder: holder,
                body: tx-sender,
                standard-id: standard-id,
                issued-at: issued-at,
                valid: true
              })
            (var-set next-cert-id (+ id u1))
            (ok id)))
      ERR_STANDARD_NOT_FOUND)))

(define-public (revoke-certification (cert-id uint))
  (begin
    (try! (only-body tx-sender))
    (match (map-get? certifications cert-id)
      cert
        (if (is-eq (get body cert) tx-sender)
            (begin
              (map-set certifications
                cert-id
                {
                  holder: (get holder cert),
                  body: (get body cert),
                  standard-id: (get standard-id cert),
                  issued-at: (get issued-at cert),
                  valid: false
                })
              (ok true))
            ERR_UNAUTHORIZED)
      ERR_CERT_NOT_FOUND)))

(define-public (record-surveillance
    (cert-id uint)
    (note (string-utf8 256)))
  (begin
    (try! (only-body tx-sender))
    (match (map-get? certifications cert-id)
      cert
        (let ((id (var-get next-surveillance-id)))
          (begin
            (map-set surveillance-records
              id
              {
                cert-id: cert-id,
                auditor: tx-sender,
                note: note
              })
            (var-set next-surveillance-id (+ id u1))
            (ok id)))
      ERR_CERT_NOT_FOUND)))

(define-read-only (get-certification (id uint))
  (map-get? certifications id))

(define-read-only (get-surveillance (id uint))
  (map-get? surveillance-records id))

