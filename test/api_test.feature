# SPDX-License-Identifier: GPL-3.0-only
Feature: HostGrid Control Plane REST API v1 Black-Box Contracts (Karate BDD)

  Background:
    * url karate.properties['api.baseUrl'] || java.lang.System.getenv('API_BASE_URL') || 'http://api:8000'
    * def uuid = function(){ return java.util.UUID.randomUUID() + '' }

  Scenario: Health endpoint returns 200 OK with security OSHP headers
    Given path '/healthz'
    When method get
    Then status 200
    And match response.status == 'ok'
    And match header X-Content-Type-Options == 'nosniff'
    And match header X-Frame-Options == 'DENY'
    And match header Referrer-Policy == '#present'

  Scenario: Unauthenticated access to protected endpoints fails closed with 401
    Given path '/api/v1/hosts'
    When method get
    Then status 401
    And match response.status == 401

    Given path '/api/v1/ops/metrics'
    When method get
    Then status 401

    Given path '/api/v1/alerts/deliveries'
    When method get
    Then status 401

  Scenario: Strict DTO validation rejects unknown fields (extra=forbid) on login
    Given path '/api/v1/auth/login'
    And request { username: 'admin', password: 'placeholder-invalid-pass-123', injected_field: true }
    When method post
    Then status 422

  Scenario: Authenticated admin can inspect fleet, audit verify, ops metrics and deliveries
    * def adminUser = java.lang.System.getenv('HOSTGRID_QA_ADMIN_USER') || 'qa_admin'
    * def adminPass = java.lang.System.getenv('HOSTGRID_QA_ADMIN_PASS') || 'placeholder-qa-admin-pass-2026!'
    Given path '/api/v1/auth/login'
    And request { username: '#(adminUser)', password: '#(adminPass)' }
    When method post
    Then status 200
    And match response.access_token == '#string'
    * def bearerHeader = 'Bearer ' + response.access_token

    Given path '/api/v1/auth/me'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.username == adminUser

    Given path '/api/v1/audit/verify'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.valid == true

    Given path '/api/v1/ops/metrics'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response contains 'hostgrid_hosts_total'

    Given path '/api/v1/alerts/deliveries'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.items == '#[]'

    Given path '/api/v1/hosts'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.items == '#[]'

    Given path '/api/v1/eol'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And assert response.total >= 1

    Given path '/api/v1/cves/search'
    And param q = 'CVE-2024-6387'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.items == '#[]'

    Given path '/api/v1/ops/maintenance/prune'
    And param dry_run = true
    And header Authorization = bearerHeader
    When method post
    Then status 200
    And match response.dry_run == true
    And match response.pruned_snapshots == '#number'

    Given path '/api/v1/cves/rescan-fleet'
    And param async_mode = true
    And header Authorization = bearerHeader
    When method post
    Then status 202
    And match response.job_type == 'cve.rescan_fleet'
    * def queuedJobId = response.id

    Given path '/api/v1/ops/jobs', queuedJobId
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.id == queuedJobId

    Given path '/api/v1/ops/jobs'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And assert response.total >= 1

    Given path '/api/v1/enrollments/tokens'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.items == '#[]'

    Given path '/api/v1/bundles'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.items == '#[]'

    Given path '/api/v1/patching/plans'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.items == '#[]'

    Given path '/api/v1/alerts/webhooks'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.items == '#[]'

    Given path '/api/v1/users'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And assert response.total >= 1

    Given path '/api/v1/audit/logs'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And assert response.total >= 1

  Scenario: RBAC denies viewer role with 403 on admin-only endpoints
    * def adminUser = java.lang.System.getenv('HOSTGRID_QA_ADMIN_USER') || 'qa_admin'
    * def adminPass = java.lang.System.getenv('HOSTGRID_QA_ADMIN_PASS') || 'placeholder-qa-admin-pass-2026!'
    * def viewerSuffix = uuid().substring(0, 8)
    * def viewerUser = 'bdd_viewer_' + viewerSuffix
    * def viewerEmail = viewerUser + '@hostgrid.internal'
    * def viewerPass = 'placeholder-viewer-pass-2026!'

    Given path '/api/v1/auth/login'
    And request { username: '#(adminUser)', password: '#(adminPass)' }
    When method post
    Then status 200
    * def adminBearer = 'Bearer ' + response.access_token

    Given path '/api/v1/users'
    And header Authorization = adminBearer
    And request { username: '#(viewerUser)', email: '#(viewerEmail)', password: '#(viewerPass)', role: 'viewer' }
    When method post
    Then status 201
    And match response.role == 'viewer'
    * def viewerId = response.id

    Given path '/api/v1/auth/login'
    And request { username: '#(viewerUser)', password: '#(viewerPass)' }
    When method post
    Then status 200
    * def viewerBearer = 'Bearer ' + response.access_token

    Given path '/api/v1/users'
    And header Authorization = viewerBearer
    When method get
    Then status 403

    Given path '/api/v1/vault/status'
    And header Authorization = viewerBearer
    When method get
    Then status 403

    Given path '/api/v1/ops/maintenance/prune'
    And param dry_run = true
    And header Authorization = viewerBearer
    When method post
    Then status 403

    * def hookSig = 'hg-bdd-' + uuid()
    Given path '/api/v1/alerts/webhooks'
    And header Authorization = viewerBearer
    And request { name: 'viewer-denied-hook', target_url: 'https://example.com/hook', secret: '#(hookSig)', events: ['ops.test'], is_active: true }
    When method post
    Then status 403

    # Deactivate isolated viewer account cleanly
    Given path '/api/v1/users', viewerId
    And header Authorization = adminBearer
    And request { is_active: false }
    When method patch
    Then status 200
    And match response.is_active == false

  Scenario: Session lifecycle rotates JWT on refresh and revokes active token on logout
    * def adminUser = java.lang.System.getenv('HOSTGRID_QA_ADMIN_USER') || 'qa_admin'
    * def adminPass = java.lang.System.getenv('HOSTGRID_QA_ADMIN_PASS') || 'placeholder-qa-admin-pass-2026!'

    Given path '/api/v1/auth/login'
    And request { username: '#(adminUser)', password: '#(adminPass)' }
    When method post
    Then status 200
    * def firstJwt = response.access_token
    * def initialBearer = 'Bearer ' + firstJwt

    Given path '/api/v1/auth/refresh'
    And header Authorization = initialBearer
    When method post
    Then status 200
    And match response.access_token == '#string'
    And assert response.access_token != firstJwt
    * def refreshedBearer = 'Bearer ' + response.access_token

    Given path '/api/v1/auth/me'
    And header Authorization = initialBearer
    When method get
    Then status 401

    Given path '/api/v1/auth/me'
    And header Authorization = refreshedBearer
    When method get
    Then status 200
    And match response.username == adminUser

    Given path '/api/v1/auth/logout'
    And header Authorization = refreshedBearer
    When method post
    Then status 200
    And match response.status == 'logged_out'

    Given path '/api/v1/auth/me'
    And header Authorization = refreshedBearer
    When method get
    Then status 401

  Scenario: Admin Vault status reports active keyring k1
    * def adminUser = java.lang.System.getenv('HOSTGRID_QA_ADMIN_USER') || 'qa_admin'
    * def adminPass = java.lang.System.getenv('HOSTGRID_QA_ADMIN_PASS') || 'placeholder-qa-admin-pass-2026!'

    Given path '/api/v1/auth/login'
    And request { username: '#(adminUser)', password: '#(adminPass)' }
    When method post
    Then status 200
    * def bearerHeader = 'Bearer ' + response.access_token

    Given path '/api/v1/vault/status'
    And header Authorization = bearerHeader
    When method get
    Then status 200
    And match response.active_kid == 'k1'
    And match response.keyring_kids contains 'k1'
    And match response.protected_secrets_count == '#number'
    And match response.needs_rotation_count == '#number'

  Scenario: MCP JSON-RPC 2.0 supports initialize, tools/list, tools/call, and rejects unknown tools
    * def adminUser = java.lang.System.getenv('HOSTGRID_QA_ADMIN_USER') || 'qa_admin'
    * def adminPass = java.lang.System.getenv('HOSTGRID_QA_ADMIN_PASS') || 'placeholder-qa-admin-pass-2026!'
    * def unknownTool = 'unknown_tool_' + uuid().substring(0, 8)

    Given path '/api/v1/auth/login'
    And request { username: '#(adminUser)', password: '#(adminPass)' }
    When method post
    Then status 200
    * def bearerHeader = 'Bearer ' + response.access_token

    Given path '/api/v1/mcp'
    And header Authorization = bearerHeader
    And request { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }
    When method post
    Then status 200
    And match response.result.serverInfo.name == 'hostgrid-mcp'
    And match response.result.protocolVersion == '#string'

    Given path '/api/v1/mcp'
    And header Authorization = bearerHeader
    And request { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }
    When method post
    Then status 200
    And assert response.result.tools.length >= 1

    Given path '/api/v1/mcp'
    And header Authorization = bearerHeader
    And request { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'list_hosts', arguments: { limit: 10 } } }
    When method post
    Then status 200
    And match response.result.isError == false
    And match response.result.structuredContent.items == '#[]'

    Given path '/api/v1/mcp'
    And header Authorization = bearerHeader
    And request { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: '#(unknownTool)', arguments: {} } }
    When method post
    Then status 200
    And match response.error.code == -32601
    And match response.error.message contains 'Unknown MCP tool'

  Scenario: Webhook registration rejects SSRF loopback and insecure HTTP URLs with 422
    * def adminUser = java.lang.System.getenv('HOSTGRID_QA_ADMIN_USER') || 'qa_admin'
    * def adminPass = java.lang.System.getenv('HOSTGRID_QA_ADMIN_PASS') || 'placeholder-qa-admin-pass-2026!'

    Given path '/api/v1/auth/login'
    And request { username: '#(adminUser)', password: '#(adminPass)' }
    When method post
    Then status 200
    * def bearerHeader = 'Bearer ' + response.access_token

    * def hookSig = 'hg-bdd-' + uuid()
    Given path '/api/v1/alerts/webhooks'
    And header Authorization = bearerHeader
    And request { name: 'ssrf-loopback', target_url: 'https://127.0.0.1/hook', secret: '#(hookSig)', events: ['ops.test'], is_active: true }
    When method post
    Then status 422

    Given path '/api/v1/alerts/webhooks'
    And header Authorization = bearerHeader
    And request { name: 'ssrf-insecure-http', target_url: 'http://example.com/hook', secret: '#(hookSig)', events: ['ops.test'], is_active: true }
    When method post
    Then status 422
