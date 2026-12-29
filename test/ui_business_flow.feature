# SPDX-License-Identifier: GPL-3.0-only
Feature: HostGrid Web Console Business Flows & Asset Integrity (Karate UI/HTTP Contract)

  Background:
    * url karate.properties['web.url'] || karate.properties['web.baseUrl'] || java.lang.System.getenv('WEB_BASE_URL') || 'http://web:8080'
    * def headerCount = function(headers, name) { var target = name.toLowerCase(); var total = 0; for (var k in headers) { if (k.toLowerCase() === target) total += headers[k].length; } return total; }

  Scenario: Root SPA shell serves strict single-occurrence OSHP/CSP headers and valid HTML entrypoint
    Given path '/'
    When method get
    Then status 200
    And match header X-Content-Type-Options == 'nosniff'
    And match header X-Frame-Options == 'DENY'
    And match header Content-Security-Policy contains "default-src 'self'"
    And assert headerCount(responseHeaders, 'X-Content-Type-Options') == 1
    And assert headerCount(responseHeaders, 'X-Frame-Options') == 1
    And assert headerCount(responseHeaders, 'Content-Security-Policy') == 1
    And assert headerCount(responseHeaders, 'Referrer-Policy') == 1
    And assert headerCount(responseHeaders, 'Permissions-Policy') == 1
    And match response contains '<!doctype html>'

  Scenario: Unauthenticated API request through Nginx proxy fails closed with 401 and single-occurrence OSHP/CSP headers
    Given path '/api/v1/hosts'
    When method get
    Then status 401
    And match header X-Content-Type-Options == 'nosniff'
    And match header X-Frame-Options == 'DENY'
    And match header Content-Security-Policy contains "frame-ancestors 'none'"
    And assert headerCount(responseHeaders, 'X-Content-Type-Options') == 1
    And assert headerCount(responseHeaders, 'X-Frame-Options') == 1
    And assert headerCount(responseHeaders, 'Content-Security-Policy') == 1
    And assert headerCount(responseHeaders, 'Referrer-Policy') == 1
    And assert headerCount(responseHeaders, 'Permissions-Policy') == 1

  Scenario: Missing static asset under /assets/* returns deterministic 404 (not SPA fallback 200)
    Given path '/assets/nonexistent-qa11x.js'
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

    Given path '/import'
    When method get
    Then status 200
    And match response contains '<div id="root">'

    Given path '/telemetry'
    When method get
    Then status 200
    And match response contains '<div id="root">'
