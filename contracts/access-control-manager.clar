;; ============================================================================
;; ACCESS CONTROL MANAGER CONTRACT
;; ============================================================================
;; Purpose: Core access control system for managing permissions, roles, and 
;;          access policies for genomic data research platform.
;; 
;; Features:
;;   - Role-Based Access Control (RBAC) with data-owner, researcher, auditor roles
;;   - Access policy creation with configurable expiration
;;   - Access grant workflow (request -> approve/reject -> grant)
;;   - Time-limited access with automatic expiration checks
;;   - Purpose-based access control for research compliance
;;
;; Author: Genomic Data Access System
;; Version: 1.0.0
;; SIP Compliance: N/A (Custom RBAC Implementation)
;; ============================================================================

;; ============================================================================
;; CONSTANTS & ERROR CODES
;; ============================================================================

;; Contract owner (deployer)
(define-constant CONTRACT_OWNER tx-sender)

;; Role Constants
(define-constant ROLE_DATA_OWNER "data-owner")
(define-constant ROLE_RESEARCHER "researcher")
(define-constant ROLE_AUDITOR "auditor")
(define-constant ROLE_ADMIN "admin")

;; Status Constants
(define-constant STATUS_PENDING "pending")
(define-constant STATUS_APPROVED "approved")
(define-constant STATUS_REJECTED "rejected")
(define-constant STATUS_REVOKED "revoked")
(define-constant STATUS_EXPIRED "expired")

;; Policy Type Constants
(define-constant POLICY_OPEN "open")
(define-constant POLICY_RESTRICTED "restricted")
(define-constant POLICY_PRIVATE "private")

;; Error Codes
(define-constant ERR_UNAUTHORIZED (err u1000))
(define-constant ERR_USER_EXISTS (err u1001))
(define-constant ERR_USER_NOT_FOUND (err u1002))
(define-constant ERR_INVALID_ROLE (err u1003))
(define-constant ERR_POLICY_NOT_FOUND (err u1004))
(define-constant ERR_GRANT_NOT_FOUND (err u1005))
(define-constant ERR_ALREADY_APPROVED (err u1006))
(define-constant ERR_ALREADY_REVOKED (err u1007))
(define-constant ERR_ACCESS_EXPIRED (err u1008))
(define-constant ERR_CANNOT_SELF_APPROVE (err u1009))
(define-constant ERR_POLICY_INACTIVE (err u1010))
(define-constant ERR_INVALID_EXPIRY (err u1011))
(define-constant ERR_PENDING_REQUEST_EXISTS (err u1012))
(define-constant ERR_NOT_DATA_OWNER (err u1013))

;; ============================================================================
;; DATA MAPS & VARIABLES
;; ============================================================================

;; Counter for generating unique IDs
(define-data-var policy-id-nonce uint u0)
(define-data-var grant-id-nonce uint u0)

;; User roles mapping
;; Maps user principal to their role and associated institution
(define-map user-roles
  { user: principal }
  { 
    role: (string-ascii 20), 
    institution: principal,
    registered-at: uint,
    is-active: bool
  }
)

;; Access policies mapping
;; Defines access policies created by data owners for their datasets
(define-map access-policies
  { policy-id: uint }
  {
    data-owner: principal,
    data-id: (string-ascii 64),
    policy-type: (string-ascii 20),
    created-at: uint,
    expires-at: uint,
    is-active: bool,
    description: (string-ascii 256)
  }
)

;; Access grants mapping
;; Tracks individual access grants from data owners to requesters
(define-map access-grants
  { grant-id: uint }
  {
    requester: principal,
    data-owner: principal,
    policy-id: uint,
    purpose: (string-ascii 256),
    status: (string-ascii 10),
    requested-at: uint,
    approved-at: uint,
    expires-at: uint
  }
)

;; Role permissions mapping
;; Defines what each role can do in the system
(define-map role-permissions
  { role: (string-ascii 20) }
  {
    can-request: bool,
    can-approve: bool,
    can-audit: bool,
    can-revoke: bool,
    can-create-policy: bool
  }
)

;; Quick lookup: user's policies (for data owners)
(define-map user-policy-count
  { user: principal }
  { count: uint }
)

;; Quick lookup: user's grants (for requesters)
(define-map user-grant-count
  { user: principal }
  { count: uint }
)

;; ============================================================================
;; INITIALIZATION
;; ============================================================================

;; Initialize default role permissions on contract deployment
;; Data owners: can create policies, approve, revoke
;; Researchers: can request access
;; Auditors: can view audit logs
;; Admins: full access

;; Note: In Clarity, we cannot call functions at deploy time, so permissions
;; are set via the first admin action or via initial setup function

;; ============================================================================
;; PRIVATE FUNCTIONS
;; ============================================================================

;; Generate next policy ID
(define-private (get-next-policy-id)
  (let ((current-id (var-get policy-id-nonce)))
    (var-set policy-id-nonce (+ current-id u1))
    current-id
  )
)

;; Generate next grant ID  
(define-private (get-next-grant-id)
  (let ((current-id (var-get grant-id-nonce)))
    (var-set grant-id-nonce (+ current-id u1))
    current-id
  )
)

;; Check if a role is valid
(define-private (is-valid-role (role (string-ascii 20)))
  (or 
    (is-eq role ROLE_DATA_OWNER)
    (or 
      (is-eq role ROLE_RESEARCHER)
      (or 
        (is-eq role ROLE_AUDITOR)
        (is-eq role ROLE_ADMIN)
      )
    )
  )
)

;; Check if user has a specific role
(define-private (has-role (user principal) (required-role (string-ascii 20)))
  (match (map-get? user-roles { user: user })
    user-data (and 
      (is-eq (get role user-data) required-role)
      (get is-active user-data)
    )
    false
  )
)

;; Check if user is the contract owner or admin
(define-private (is-admin-or-owner (user principal))
  (or 
    (is-eq user CONTRACT_OWNER)
    (has-role user ROLE_ADMIN)
  )
)

;; Check if access has expired
(define-private (is-access-expired (expires-at uint))
  (> stacks-block-height expires-at)
)

;; Increment user policy count
(define-private (increment-policy-count (user principal))
  (let ((current-count (default-to { count: u0 } (map-get? user-policy-count { user: user }))))
    (map-set user-policy-count 
      { user: user }
      { count: (+ (get count current-count) u1) }
    )
  )
)

;; Increment user grant count
(define-private (increment-grant-count (user principal))
  (let ((current-count (default-to { count: u0 } (map-get? user-grant-count { user: user }))))
    (map-set user-grant-count 
      { user: user }
      { count: (+ (get count current-count) u1) }
    )
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - USER MANAGEMENT
;; ============================================================================

;; Register a new user with a specified role
;; @param user: Principal to register
;; @param role: Role to assign (data-owner, researcher, auditor, admin)
;; @param institution: Associated institution principal
;; @returns: (ok true) on success, error on failure
(define-public (register-user (user principal) (role (string-ascii 20)) (institution principal))
  (begin
    ;; Only admin or contract owner can register users
    (asserts! (is-admin-or-owner tx-sender) ERR_UNAUTHORIZED)
    
    ;; Check user doesn't already exist
    (asserts! (is-none (map-get? user-roles { user: user })) ERR_USER_EXISTS)
    
    ;; Validate role
    (asserts! (is-valid-role role) ERR_INVALID_ROLE)
    
    ;; Register the user
    (map-set user-roles
      { user: user }
      {
        role: role,
        institution: institution,
        registered-at: stacks-block-height,
        is-active: true
      }
    )
    
    (ok true)
  )
)

;; Update user role (admin only)
;; @param user: Principal whose role to update
;; @param new-role: New role to assign
;; @returns: (ok true) on success, error on failure
(define-public (update-user-role (user principal) (new-role (string-ascii 20)))
  (let ((user-data (unwrap! (map-get? user-roles { user: user }) ERR_USER_NOT_FOUND)))
    ;; Only admin or contract owner can update roles
    (asserts! (is-admin-or-owner tx-sender) ERR_UNAUTHORIZED)
    
    ;; Validate new role
    (asserts! (is-valid-role new-role) ERR_INVALID_ROLE)
    
    ;; Update the role
    (map-set user-roles
      { user: user }
      (merge user-data { role: new-role })
    )
    
    (ok true)
  )
)

;; Deactivate a user (admin only)
;; @param user: Principal to deactivate
;; @returns: (ok true) on success, error on failure
(define-public (deactivate-user (user principal))
  (let ((user-data (unwrap! (map-get? user-roles { user: user }) ERR_USER_NOT_FOUND)))
    ;; Only admin or contract owner can deactivate
    (asserts! (is-admin-or-owner tx-sender) ERR_UNAUTHORIZED)
    
    ;; Deactivate the user
    (map-set user-roles
      { user: user }
      (merge user-data { is-active: false })
    )
    
    (ok true)
  )
)

;; Reactivate a user (admin only)
;; @param user: Principal to reactivate
;; @returns: (ok true) on success, error on failure
(define-public (reactivate-user (user principal))
  (let ((user-data (unwrap! (map-get? user-roles { user: user }) ERR_USER_NOT_FOUND)))
    ;; Only admin or contract owner can reactivate
    (asserts! (is-admin-or-owner tx-sender) ERR_UNAUTHORIZED)
    
    ;; Reactivate the user
    (map-set user-roles
      { user: user }
      (merge user-data { is-active: true })
    )
    
    (ok true)
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - ACCESS POLICY MANAGEMENT
;; ============================================================================

;; Create a new access policy for a dataset
;; @param data-id: Unique identifier for the dataset
;; @param policy-type: Type of policy (open, restricted, private)
;; @param expires-at: Block height when policy expires
;; @param description: Human-readable description of the policy
;; @returns: (ok policy-id) on success, error on failure
(define-public (create-access-policy 
  (data-id (string-ascii 64)) 
  (policy-type (string-ascii 20)) 
  (expires-at uint)
  (description (string-ascii 256))
)
  (let (
    (caller tx-sender)
    (policy-id (get-next-policy-id))
  )
    ;; Caller must be a registered data owner
    (asserts! (has-role caller ROLE_DATA_OWNER) ERR_UNAUTHORIZED)
    
    ;; Expiry must be in the future
    (asserts! (> expires-at stacks-block-height) ERR_INVALID_EXPIRY)
    
    ;; Create the policy
    (map-set access-policies
      { policy-id: policy-id }
      {
        data-owner: caller,
        data-id: data-id,
        policy-type: policy-type,
        created-at: stacks-block-height,
        expires-at: expires-at,
        is-active: true,
        description: description
      }
    )
    
    ;; Increment owner's policy count
    (increment-policy-count caller)
    
    (ok policy-id)
  )
)

;; Update an existing policy's description or type
;; @param policy-id: ID of the policy to update
;; @param new-policy-type: New policy type
;; @param new-description: New description
;; @returns: (ok true) on success, error on failure
(define-public (update-access-policy 
  (policy-id uint) 
  (new-policy-type (string-ascii 20))
  (new-description (string-ascii 256))
)
  (let ((policy (unwrap! (map-get? access-policies { policy-id: policy-id }) ERR_POLICY_NOT_FOUND)))
    ;; Only the data owner can update their policy
    (asserts! (is-eq tx-sender (get data-owner policy)) ERR_NOT_DATA_OWNER)
    
    ;; Policy must be active
    (asserts! (get is-active policy) ERR_POLICY_INACTIVE)
    
    ;; Update the policy
    (map-set access-policies
      { policy-id: policy-id }
      (merge policy { 
        policy-type: new-policy-type,
        description: new-description 
      })
    )
    
    (ok true)
  )
)

;; Deactivate an access policy
;; @param policy-id: ID of the policy to deactivate
;; @returns: (ok true) on success, error on failure
(define-public (deactivate-policy (policy-id uint))
  (let ((policy (unwrap! (map-get? access-policies { policy-id: policy-id }) ERR_POLICY_NOT_FOUND)))
    ;; Only the data owner or admin can deactivate
    (asserts! (or 
      (is-eq tx-sender (get data-owner policy))
      (is-admin-or-owner tx-sender)
    ) ERR_UNAUTHORIZED)
    
    ;; Deactivate the policy
    (map-set access-policies
      { policy-id: policy-id }
      (merge policy { is-active: false })
    )
    
    (ok true)
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - ACCESS REQUEST & GRANT MANAGEMENT
;; ============================================================================

;; Request access to a dataset
;; @param policy-id: ID of the policy to request access under
;; @param purpose: Research purpose for the access
;; @returns: (ok grant-id) on success, error on failure
(define-public (request-access (policy-id uint) (purpose (string-ascii 256)))
  (let (
    (caller tx-sender)
    (policy (unwrap! (map-get? access-policies { policy-id: policy-id }) ERR_POLICY_NOT_FOUND))
    (grant-id (get-next-grant-id))
  )
    ;; Caller must be a registered researcher
    (asserts! (has-role caller ROLE_RESEARCHER) ERR_UNAUTHORIZED)
    
    ;; Policy must be active
    (asserts! (get is-active policy) ERR_POLICY_INACTIVE)
    
    ;; Policy must not be expired
    (asserts! (not (is-access-expired (get expires-at policy))) ERR_ACCESS_EXPIRED)
    
    ;; Cannot request access to own data
    (asserts! (not (is-eq caller (get data-owner policy))) ERR_CANNOT_SELF_APPROVE)
    
    ;; Create the access grant request
    (map-set access-grants
      { grant-id: grant-id }
      {
        requester: caller,
        data-owner: (get data-owner policy),
        policy-id: policy-id,
        purpose: purpose,
        status: STATUS_PENDING,
        requested-at: stacks-block-height,
        approved-at: u0,
        expires-at: u0
      }
    )
    
    ;; Increment requester's grant count
    (increment-grant-count caller)
    
    (ok grant-id)
  )
)

;; Approve an access request
;; @param grant-id: ID of the grant to approve
;; @param grant-duration: Number of blocks the access should last
;; @returns: (ok true) on success, error on failure
(define-public (approve-access (grant-id uint) (grant-duration uint))
  (let (
    (grant (unwrap! (map-get? access-grants { grant-id: grant-id }) ERR_GRANT_NOT_FOUND))
    (caller tx-sender)
  )
    ;; Only the data owner can approve
    (asserts! (is-eq caller (get data-owner grant)) ERR_UNAUTHORIZED)
    
    ;; Grant must be pending
    (asserts! (is-eq (get status grant) STATUS_PENDING) ERR_ALREADY_APPROVED)
    
    ;; Update the grant to approved
    (map-set access-grants
      { grant-id: grant-id }
      (merge grant {
        status: STATUS_APPROVED,
        approved-at: stacks-block-height,
        expires-at: (+ stacks-block-height grant-duration)
      })
    )
    
    (ok true)
  )
)

;; Reject an access request
;; @param grant-id: ID of the grant to reject
;; @returns: (ok true) on success, error on failure
(define-public (reject-access (grant-id uint))
  (let (
    (grant (unwrap! (map-get? access-grants { grant-id: grant-id }) ERR_GRANT_NOT_FOUND))
    (caller tx-sender)
  )
    ;; Only the data owner can reject
    (asserts! (is-eq caller (get data-owner grant)) ERR_UNAUTHORIZED)
    
    ;; Grant must be pending
    (asserts! (is-eq (get status grant) STATUS_PENDING) ERR_ALREADY_APPROVED)
    
    ;; Update the grant to rejected
    (map-set access-grants
      { grant-id: grant-id }
      (merge grant { status: STATUS_REJECTED })
    )
    
    (ok true)
  )
)

;; Revoke a previously approved access grant
;; @param grant-id: ID of the grant to revoke
;; @returns: (ok true) on success, error on failure
(define-public (revoke-access (grant-id uint))
  (let (
    (grant (unwrap! (map-get? access-grants { grant-id: grant-id }) ERR_GRANT_NOT_FOUND))
    (caller tx-sender)
  )
    ;; Only the data owner or admin can revoke
    (asserts! (or 
      (is-eq caller (get data-owner grant))
      (is-admin-or-owner caller)
    ) ERR_UNAUTHORIZED)
    
    ;; Grant must be approved (can't revoke pending/rejected)
    (asserts! (is-eq (get status grant) STATUS_APPROVED) ERR_ALREADY_REVOKED)
    
    ;; Update the grant to revoked
    (map-set access-grants
      { grant-id: grant-id }
      (merge grant { status: STATUS_REVOKED })
    )
    
    (ok true)
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - ROLE PERMISSIONS SETUP
;; ============================================================================

;; Initialize or update role permissions (admin only)
;; @param role: Role to configure
;; @param can-request: Can this role request access?
;; @param can-approve: Can this role approve requests?
;; @param can-audit: Can this role view audit logs?
;; @param can-revoke: Can this role revoke access?
;; @param can-create-policy: Can this role create policies?
;; @returns: (ok true) on success, error on failure
(define-public (set-role-permissions 
  (role (string-ascii 20))
  (can-request bool)
  (can-approve bool)
  (can-audit bool)
  (can-revoke bool)
  (can-create-policy bool)
)
  (begin
    ;; Only admin or contract owner can set permissions
    (asserts! (is-admin-or-owner tx-sender) ERR_UNAUTHORIZED)
    
    ;; Validate role
    (asserts! (is-valid-role role) ERR_INVALID_ROLE)
    
    ;; Set the permissions
    (map-set role-permissions
      { role: role }
      {
        can-request: can-request,
        can-approve: can-approve,
        can-audit: can-audit,
        can-revoke: can-revoke,
        can-create-policy: can-create-policy
      }
    )
    
    (ok true)
  )
)

;; ============================================================================
;; READ-ONLY FUNCTIONS
;; ============================================================================

;; Get user role information
;; @param user: Principal to query
;; @returns: User role data or none
(define-read-only (get-user-role (user principal))
  (map-get? user-roles { user: user })
)

;; Check if a user is registered and active
;; @param user: Principal to check
;; @returns: true if user is registered and active
(define-read-only (is-user-active (user principal))
  (match (map-get? user-roles { user: user })
    user-data (get is-active user-data)
    false
  )
)

;; Get access policy details
;; @param policy-id: ID of the policy to query
;; @returns: Policy data or none
(define-read-only (get-access-policy (policy-id uint))
  (map-get? access-policies { policy-id: policy-id })
)

;; Check if a policy is currently active and not expired
;; @param policy-id: ID of the policy to check
;; @returns: true if policy is active and not expired
(define-read-only (is-policy-valid (policy-id uint))
  (match (map-get? access-policies { policy-id: policy-id })
    policy (and 
      (get is-active policy)
      (not (is-access-expired (get expires-at policy)))
    )
    false
  )
)

;; Get access grant details
;; @param grant-id: ID of the grant to query
;; @returns: Grant data or none
(define-read-only (get-access-grant (grant-id uint))
  (map-get? access-grants { grant-id: grant-id })
)

;; Check if a grant is currently valid (approved and not expired)
;; @param grant-id: ID of the grant to check
;; @returns: true if grant is approved and not expired
(define-read-only (is-grant-valid (grant-id uint))
  (match (map-get? access-grants { grant-id: grant-id })
    grant (and 
      (is-eq (get status grant) STATUS_APPROVED)
      (not (is-access-expired (get expires-at grant)))
    )
    false
  )
)

;; Check if a user has valid access to a policy
;; @param user: Principal to check
;; @param policy-id: Policy ID to check access for
;; @returns: true if user has valid access
(define-read-only (has-valid-access (user principal) (policy-id uint))
  (let ((policy (map-get? access-policies { policy-id: policy-id })))
    (match policy
      p (if (is-eq user (get data-owner p))
          true  ;; Data owner always has access
          false ;; For others, they need to check individual grants
        )
      false
    )
  )
)

;; Get role permissions
;; @param role: Role to query
;; @returns: Role permissions or none
(define-read-only (get-role-permissions (role (string-ascii 20)))
  (map-get? role-permissions { role: role })
)

;; Get user's policy count
;; @param user: Principal to query
;; @returns: Number of policies created by user
(define-read-only (get-user-policy-count (user principal))
  (default-to { count: u0 } (map-get? user-policy-count { user: user }))
)

;; Get user's grant count
;; @param user: Principal to query
;; @returns: Number of grants associated with user
(define-read-only (get-user-grant-count (user principal))
  (default-to { count: u0 } (map-get? user-grant-count { user: user }))
)

;; Get current policy ID nonce (total policies created)
;; @returns: Current policy nonce
(define-read-only (get-total-policies)
  (var-get policy-id-nonce)
)

;; Get current grant ID nonce (total grants created)
;; @returns: Current grant nonce
(define-read-only (get-total-grants)
  (var-get grant-id-nonce)
)

;; Check if caller is contract owner
;; @returns: true if tx-sender is contract owner
(define-read-only (is-contract-owner)
  (is-eq tx-sender CONTRACT_OWNER)
)

;; Get the contract owner principal
;; @returns: Contract owner principal
(define-read-only (get-contract-owner)
  CONTRACT_OWNER
)
