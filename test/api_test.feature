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
