# SPDX-License-Identifier: GPL-3.0-only
Feature: HostGrid Web Console Business Flows & Asset Integrity (Karate UI/HTTP Contract)

  Background:
    * url karate.properties['web.baseUrl'] || java.lang.System.getenv('WEB_BASE_URL') || 'http://web:8080'

  Scenario: Root SPA shell serves strict OSHP/CSP headers and valid HTML entrypoint
    Given path '/'
    When method get
    Then status 200
    And match header X-Content-Type-Options == 'nosniff'
    And match header X-Frame-Options == 'DENY'
    And match header Content-Security-Policy contains "default-src 'self'"
    And match response contains '<!doctype html>'

  Scenario: Missing static asset under /assets/* returns deterministic 404 (not SPA fallback 200)
    Given path '/assets/nonexistent-bundle-404.js'
    When method get
    Then status 404

  Scenario: Healthz proxy endpoint and SPA deep routes respond cleanly
    Given path '/healthz'
    When method get
    Then status 200

    Given path '/operations'
    When method get
    Then status 200
    And match response contains '<div id="root">'

    Given path '/cves'
    When method get
    Then status 200
    And match response contains '<div id="root">'

    Given path '/governance'
    When method get
    Then status 200
    And match response contains '<div id="root">'

    Given path '/airgap'
    When method get
    Then status 200
    And match response contains '<div id="root">'
