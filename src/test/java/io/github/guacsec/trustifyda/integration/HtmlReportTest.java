/*
 * Copyright 2023-2025 Trustify Dependency Analytics Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package io.github.guacsec.trustifyda.integration;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.equalToJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static io.github.guacsec.trustifyda.extensions.WiremockExtension.TRUSTIFY_TOKEN;
import static io.restassured.RestAssured.given;
import static org.apache.camel.Exchange.CONTENT_TYPE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.hamcrest.text.MatchesPattern;
import org.htmlunit.BrowserVersion;
import org.htmlunit.WebClient;
import org.htmlunit.html.DomAttr;
import org.htmlunit.html.DomElement;
import org.htmlunit.html.DomNodeList;
import org.htmlunit.html.HtmlAnchor;
import org.htmlunit.html.HtmlButton;
import org.htmlunit.html.HtmlElement;
import org.htmlunit.html.HtmlHeading4;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.html.HtmlTableBody;
import org.htmlunit.html.HtmlTableDataCell;
import org.junit.jupiter.api.Test;

import io.quarkus.test.junit.QuarkusTest;

import jakarta.ws.rs.core.MediaType;

@QuarkusTest
public class HtmlReportTest extends AbstractAnalysisTest {

  private static final String CYCLONEDX = "cyclonedx";

  @Test
  public void testHtml() throws IOException {
    stubAllProviders();

    String body =
        given()
            .header(CONTENT_TYPE, Constants.CYCLONEDX_MEDIATYPE_JSON)
            .body(loadSBOMFile(CYCLONEDX))
            .header("Accept", MediaType.TEXT_HTML)
            .when()
            .post("/api/v5/analysis")
            .then()
            .assertThat()
            .statusCode(200)
            .contentType(MediaType.TEXT_HTML)
            .header(
                Constants.EXHORT_REQUEST_ID_HEADER,
                MatchesPattern.matchesPattern(REGEX_MATCHER_REQUEST_ID))
            .extract()
            .body()
            .asString();

    var webClient = initWebClient();
    HtmlPage page = extractPage(webClient, body);
    HtmlButton srcBtn = page.getFirstByXPath("//button[@aria-label='trustify/redhat-csaf source']");
    assertNotNull(srcBtn);

    page = click(webClient, srcBtn);

    DomNodeList<DomElement> tables = page.getElementsByTagName("table");
    assertEquals(4, tables.size()); // dependencies table and licenses table
    DomElement table = tables.get(0); // dependencies table
    HtmlTableBody tbody = getTableBodyForDependency("io.quarkus:quarkus-hibernate-orm", table);
    assertNotNull(tbody);
    page = expandTransitiveTableDataCell(webClient, tbody);

    table =
        page.getFirstByXPath(
            "//table[contains(@aria-label, 'trustify/osv-github transitive vulnerabilities')]");
    List<HtmlTableBody> tbodies = table.getByXPath(".//tbody");
    List<HtmlTableBody> issues =
        tbodies.stream()
            .filter(
                issuesTbody -> {
                  List<HtmlAnchor> tds = issuesTbody.getByXPath("./tr/td");
                  return tds.size() == 6;
                })
            .toList();
    assertNotNull(issues);
    assertEquals(5, issues.size());
    DomAttr remediationLink = (DomAttr) issues.get(0).getByXPath("./tr/td[6]/a/@href").get(0);
    assertNotNull(remediationLink);
    assertEquals(
        "https://maven.repository.redhat.com/ga/com/fasterxml/jackson/core/jackson-databind/2.13.1.2-redhat-00001",
        remediationLink.getValue());
  }

  @Test
  public void testHtmlVulnerabilityTitleWithScriptEndTag() throws IOException {
    // Regression test: a CVE title containing a literal "</script" used to terminate the
    // inline <script> element that carries window.appData, leaving the embedded data broken.
    // The React app then crashed with "Cannot read properties of undefined (reading 'report')".
    stubAllProviders();
    server.stubFor(
        post(urlEqualTo(Constants.TRUSTIFY_ANALYZE_PATH))
            .atPriority(1) // takes precedence over the generic stub from stubAllProviders()
            .withHeader(Constants.AUTHORIZATION_HEADER, equalTo("Bearer " + TRUSTIFY_TOKEN))
            .withHeader(CONTENT_TYPE, containing(MediaType.APPLICATION_JSON))
            .withRequestBody(
                equalToJson(loadFileAsString("__files/trustify/maven_request.json"), true, false))
            .willReturn(
                aResponse()
                    .withStatus(200)
                    .withHeader(CONTENT_TYPE, MediaType.APPLICATION_JSON)
                    .withBodyFile("trustify/maven_report_script_title.json")));

    String body =
        given()
            .header(CONTENT_TYPE, Constants.CYCLONEDX_MEDIATYPE_JSON)
            .body(loadSBOMFile(CYCLONEDX))
            .header("Accept", MediaType.TEXT_HTML)
            .when()
            .post("/api/v5/analysis")
            .then()
            .assertThat()
            .statusCode(200)
            .contentType(MediaType.TEXT_HTML)
            .extract()
            .body()
            .asString();

    // The raw "</script" from the vulnerability title must not appear inside the inline data
    assertTrue(
        !body.contains("</script at the end of a serialized function body"),
        "HTML report must not contain a raw \"</script\" from embedded data");

    var webClient = initWebClient();
    // executes the inline scripts; throws on script errors (e.g. broken window.appData)
    HtmlPage page = extractPage(webClient, body);

    String pageText = page.asNormalizedText();
    assertTrue(
        pageText.contains("overview of security issues"),
        "Report should render once window.appData is intact");
  }

  @Test
  public void testHtmlRemediationDetails() throws IOException {
    stubAllProviders();

    String body =
        given()
            .header(CONTENT_TYPE, Constants.CYCLONEDX_MEDIATYPE_JSON)
            .body(loadSBOMFile(CYCLONEDX))
            .header("Accept", MediaType.TEXT_HTML)
            .when()
            .post("/api/v5/analysis")
            .then()
            .assertThat()
            .statusCode(200)
            .contentType(MediaType.TEXT_HTML)
            .header(
                Constants.EXHORT_REQUEST_ID_HEADER,
                MatchesPattern.matchesPattern(REGEX_MATCHER_REQUEST_ID))
            .extract()
            .body()
            .asString();

    var webClient = initWebClient();
    HtmlPage page = extractPage(webClient, body);
    HtmlButton srcBtn = page.getFirstByXPath("//button[@aria-label='trustify/redhat-csaf source']");
    assertNotNull(srcBtn);

    page = click(webClient, srcBtn);

    DomNodeList<DomElement> tables = page.getElementsByTagName("table");
    DomElement table = tables.get(0);
    HtmlTableBody tbody = getTableBodyForDependency("io.quarkus:quarkus-hibernate-orm", table);
    assertNotNull(tbody);
    page = expandTransitiveTableDataCell(webClient, tbody);

    table =
        page.getFirstByXPath(
            "//table[contains(@aria-label, 'trustify/osv-github transitive vulnerabilities')]");
    List<HtmlTableBody> tbodies = table.getByXPath(".//tbody");
    List<HtmlTableBody> issues =
        tbodies.stream()
            .filter(
                issuesTbody -> {
                  List<HtmlAnchor> tds = issuesTbody.getByXPath("./tr/td");
                  return tds.size() == 6;
                })
            .toList();
    assertNotNull(issues);

    HtmlTableBody cve42003 =
        issues.stream()
            .filter(issue -> issue.asNormalizedText().contains("CVE-2022-42003"))
            .findFirst()
            .orElse(null);
    assertNotNull(cve42003, "CVE-2022-42003 issue row should be present");

    HtmlElement remediationCell = cve42003.getFirstByXPath("./tr/td[6]");
    assertNotNull(remediationCell);

    HtmlButton popoverTrigger = remediationCell.getFirstByXPath(".//button");
    assertNotNull(popoverTrigger, "Remediation cell should contain a popover trigger button");
    assertTrue(
        remediationCell.getTextContent().contains("Workaround"),
        "Remediation cell should display Workaround category label");

    page = click(webClient, popoverTrigger);

    HtmlElement popoverDialog = page.getFirstByXPath("//div[@role='dialog']");
    assertNotNull(popoverDialog, "Clicking the trigger should open a popover dialog");

    HtmlElement categoryLabel =
        popoverDialog.getFirstByXPath(".//strong[contains(text(),'Workaround')]");
    assertNotNull(categoryLabel, "Popover should display remediation category label");

    HtmlAnchor detailsLink =
        popoverDialog.getFirstByXPath(".//a[contains(@href, 'jackson-databind')]");
    assertNotNull(detailsLink, "Popover should display remediation details link");
    assertEquals(
        "https://github.com/FasterXML/jackson-databind/issues/3590",
        detailsLink.getAttribute("href"));
    assertTrue(
        detailsLink.getTextContent().contains("Disable UNWRAP_SINGLE_VALUE_ARRAYS"),
        "Details link text should contain remediation details");

    String popoverText = popoverDialog.asNormalizedText();
    assertTrue(popoverText.contains("GHSA-jjjh-jjxp-wpff"), "Popover should display advisory ID");
  }

  @Test
  public void testHtmlLicensesTableAndPieChart() throws IOException {
    stubAllProviders();

    String body =
        given()
            .header(CONTENT_TYPE, Constants.CYCLONEDX_MEDIATYPE_JSON)
            .body(loadSBOMFile(CYCLONEDX))
            .header("Accept", MediaType.TEXT_HTML)
            .when()
            .post("/api/v5/analysis")
            .then()
            .assertThat()
            .statusCode(200)
            .contentType(MediaType.TEXT_HTML)
            .header(
                Constants.EXHORT_REQUEST_ID_HEADER,
                MatchesPattern.matchesPattern(REGEX_MATCHER_REQUEST_ID))
            .extract()
            .body()
            .asString();

    var webClient = initWebClient();
    HtmlPage page = extractPage(webClient, body);

    // Summary section: license pie chart (License Summary + Concluded licenses)
    String pageText = page.asNormalizedText();
    assertTrue(
        pageText.contains("License Summary"),
        "Page should contain License Summary from the license card");
    assertTrue(
        pageText.contains("Total licenses"),
        "Page should contain Concluded licenses (pie chart subtitle)");

    // Licenses tab (deps.dev from stub)
    HtmlButton licensesTab = page.getFirstByXPath("//button[@aria-label='deps.dev source']");
    assertNotNull(licensesTab, "Licenses tab (deps.dev source) should be present");

    page = click(webClient, licensesTab);

    // Licenses table visible after selecting the tab (aria-label is "<source> table", e.g.
    // "deps.dev table")
    DomElement licensesTable =
        page.getFirstByXPath(
            "//table[contains(@aria-label, 'deps.dev') and contains(@aria-label, 'table')]");
    assertNotNull(licensesTable, "Licenses table should be present when licenses tab is selected");
  }

  @Test
  public void testHtmlUnauthorized() throws IOException {
    stubAllProviders();

    String body =
        given()
            .header(CONTENT_TYPE, Constants.CYCLONEDX_MEDIATYPE_JSON)
            .body(loadSBOMFile(CYCLONEDX))
            .header("Accept", MediaType.TEXT_HTML)
            .header(Constants.TRUSTIFY_TOKEN_HEADER, INVALID_TOKEN)
            .when()
            .post("/api/v5/analysis")
            .then()
            .assertThat()
            .statusCode(200)
            .contentType(MediaType.TEXT_HTML)
            .header(
                Constants.EXHORT_REQUEST_ID_HEADER,
                MatchesPattern.matchesPattern(REGEX_MATCHER_REQUEST_ID))
            .extract()
            .body()
            .asString();

    var webClient = initWebClient();
    HtmlPage page = extractPage(webClient, body);
    HtmlHeading4 heading = page.getFirstByXPath("//div[@class='pf-v5-c-alert pf-m-warning']/h4");
    assertEquals(
        "Warning alert:Trustify: Unauthorized: Verify the provided credentials are valid.",
        heading.getTextContent());

    // Select the Trustify Source
    HtmlButton srcBtn = page.getFirstByXPath("//button[@aria-label='trustify source']");
    assertNotNull(srcBtn);
    page = click(webClient, srcBtn);
    final String pageAsText = page.asNormalizedText();
    assertTrue(pageAsText.contains("No results found"));

    verifyTrustifyRequest(INVALID_TOKEN);
  }

  @Test
  public void testHtmlForbidden() throws IOException {
    stubAllProviders();

    String body =
        given()
            .header(CONTENT_TYPE, Constants.CYCLONEDX_MEDIATYPE_JSON)
            .body(loadSBOMFile(CYCLONEDX))
            .header("Accept", MediaType.TEXT_HTML)
            .header(Constants.TRUSTIFY_TOKEN_HEADER, UNAUTH_TOKEN)
            .when()
            .post("/api/v5/analysis")
            .then()
            .assertThat()
            .statusCode(200)
            .contentType(MediaType.TEXT_HTML)
            .header(
                Constants.EXHORT_REQUEST_ID_HEADER,
                MatchesPattern.matchesPattern(REGEX_MATCHER_REQUEST_ID))
            .extract()
            .body()
            .asString();
    var webClient = initWebClient();
    HtmlPage page = extractPage(webClient, body);
    HtmlHeading4 heading = page.getFirstByXPath("//div[@class='pf-v5-c-alert pf-m-warning']/h4");
    assertEquals(
        "Warning alert:Trustify: Forbidden: The provided credentials don't have the required"
            + " permissions.",
        heading.getTextContent());

    // Select the TRUSTIFY Source
    HtmlButton srcBtn = page.getFirstByXPath("//button[@aria-label='trustify source']");
    assertNotNull(srcBtn);
    page = click(webClient, srcBtn);
    final String pageAsText = page.asNormalizedText();
    assertTrue(pageAsText.contains("No results found"));

    verifyTrustifyRequest(UNAUTH_TOKEN);
  }

  @Test
  public void testHtmlError() throws IOException {
    stubAllProviders();

    String body =
        given()
            .header(CONTENT_TYPE, Constants.CYCLONEDX_MEDIATYPE_JSON)
            .body(loadSBOMFile(CYCLONEDX))
            .header("Accept", MediaType.TEXT_HTML)
            .header(Constants.TRUSTIFY_TOKEN_HEADER, ERROR_TOKEN)
            .when()
            .post("/api/v5/analysis")
            .then()
            .assertThat()
            .header(
                Constants.EXHORT_REQUEST_ID_HEADER,
                MatchesPattern.matchesPattern(REGEX_MATCHER_REQUEST_ID))
            .statusCode(200)
            .contentType(MediaType.TEXT_HTML)
            .extract()
            .body()
            .asString();

    var webClient = initWebClient();
    HtmlPage page = extractPage(webClient, body);
    List<HtmlHeading4> headings = page.getByXPath("//div[@class='pf-v5-c-alert pf-m-danger']/h4");
    boolean foundHeading = false;
    for (HtmlHeading4 heading : headings) {
      String headingText = heading.getTextContent();
      if (headingText.contains("Trustify")) {
        foundHeading = true;
        assertEquals("Danger alert:Trustify: Server Error: Unexpected error", headingText);
        break;
      }
    }
    assertTrue(foundHeading, "No heading with 'TRUSTIFY' found for hmtl error");
    // Select the Trustify Source
    HtmlButton srcBtn = page.getFirstByXPath("//button[@aria-label='trustify source']");
    assertNotNull(srcBtn);
    page = click(webClient, srcBtn);
    final String pageAsText = page.asNormalizedText();
    assertTrue(pageAsText.contains("No results found"));

    verifyTrustifyRequest(ERROR_TOKEN);
  }

  @Test
  public void testBatchHtmlWithToken() throws IOException {
    stubAllProviders();

    String body =
        given()
            .header(CONTENT_TYPE, Constants.CYCLONEDX_MEDIATYPE_JSON)
            .body(loadBatchSBOMFile(CYCLONEDX))
            .header("Accept", MediaType.TEXT_HTML)
            .header(Constants.TRUSTIFY_TOKEN_HEADER, OK_TOKEN)
            .when()
            .post("/api/v5/batch-analysis")
            .then()
            .assertThat()
            .statusCode(200)
            .contentType(MediaType.TEXT_HTML)
            .header(
                Constants.EXHORT_REQUEST_ID_HEADER,
                MatchesPattern.matchesPattern(REGEX_MATCHER_REQUEST_ID))
            .extract()
            .body()
            .asString();

    var webClient = initWebClient();
    HtmlPage page = extractPage(webClient, body);
    // Find the root div element with id "root"
    HtmlElement rootElement = page.getFirstByXPath("//div[@id='root']");

    // Verify multi tab layout
    List<HtmlElement> sectionElements = rootElement.getByXPath("./section");
    assertEquals(1, sectionElements.size());
    List<HtmlAnchor> anchorElements =
        page.getByXPath("//a[contains(@href, 'https://test-catalog.example.com/containers')]");
    assertTrue(!anchorElements.isEmpty(), "At least one href contains the desired substring");
    verifyTrustifyRequest(OK_TOKEN, 3);
  }

  /** Verifies that batch HTML report tabs are rendered in alphabetical order by PURL key. */
  @Test
  public void testBatchHtmlTabsAreSortedAlphabetically() throws IOException {
    stubAllProviders();

    // Given a batch analysis request with multiple SBOMs
    String body =
        given()
            .header(CONTENT_TYPE, Constants.CYCLONEDX_MEDIATYPE_JSON)
            .body(loadBatchSBOMFile(CYCLONEDX))
            .header("Accept", MediaType.TEXT_HTML)
            .header(Constants.TRUSTIFY_TOKEN_HEADER, OK_TOKEN)
            .when()
            .post("/api/v5/batch-analysis")
            .then()
            .assertThat()
            .statusCode(200)
            .contentType(MediaType.TEXT_HTML)
            .extract()
            .body()
            .asString();

    // When the HTML page is rendered
    var webClient = initWebClient();
    HtmlPage page = extractPage(webClient, body);

    // Then the outer tab buttons appear in alphabetical order by PURL key.
    // DockerTabbedLayout tab buttons have aria-label="${purlKey} source".
    List<HtmlButton> tabButtons =
        page.getByXPath(
            "//button[contains(@aria-label, 'pkg:') and contains(@aria-label, ' source')]");
    assertTrue(
        tabButtons.size() >= 2, "Expected at least 2 batch tabs but found " + tabButtons.size());

    List<String> ariaLabels = new ArrayList<>();
    for (HtmlButton btn : tabButtons) {
      ariaLabels.add(btn.getAttribute("aria-label"));
    }

    for (int i = 0; i < ariaLabels.size() - 1; i++) {
      assertTrue(
          ariaLabels.get(i).compareTo(ariaLabels.get(i + 1)) <= 0,
          String.format(
              "Tab at index %d ('%s') should come before tab at index %d ('%s') alphabetically",
              i, ariaLabels.get(i), i + 1, ariaLabels.get(i + 1)));
    }
  }

  private HtmlTableBody getTableBodyForDependency(String depRef, DomElement table) {
    List<HtmlTableBody> tbodies = table.getByXPath(".//tbody");
    return tbodies.stream()
        .filter(
            tbody -> {
              HtmlAnchor a = tbody.getFirstByXPath("./tr/th/a");
              return a.getTextContent().equals(depRef);
            })
        .findFirst()
        .orElse(null);
  }

  private HtmlPage expandTransitiveTableDataCell(WebClient webClient, HtmlTableBody tbody) {
    return expandTableDataCell(webClient, tbody, "Transitive Vulnerabilities");
  }

  private HtmlPage expandTableDataCell(WebClient webClient, HtmlTableBody tbody, String dataLabel) {
    HtmlTableDataCell td =
        tbody.getFirstByXPath(String.format("./tr/td[@data-label='%s']", dataLabel));
    if (td.getAttribute("class").contains("pf-m-expanded")) {
      return tbody.getHtmlPageOrNull();
    }
    HtmlButton button = td.getFirstByXPath("./button");
    return click(webClient, button);
  }

  private WebClient initWebClient() {
    WebClient webClient = new WebClient(BrowserVersion.BEST_SUPPORTED);
    webClient.getOptions().setJavaScriptEnabled(true);
    webClient.getOptions().setThrowExceptionOnScriptError(true);
    webClient.getOptions().setCssEnabled(false); // Disable CSS to avoid warnings
    webClient.getOptions().setPrintContentOnFailingStatusCode(false);

    return webClient;
  }

  private HtmlPage extractPage(WebClient webClient, String html) {
    HtmlPage page = null;
    try {
      page = webClient.loadHtmlCodeIntoCurrentWindow(html);
    } catch (IOException e) {
      fail("The string is not valid HTML.", e);
    }
    webClient.waitForBackgroundJavaScript(50000);
    assertNotNull(page, "Page should not be null");
    assertTrue(page.isHtmlPage(), "The string is valid HTML.");
    assertEquals("Dependency Analysis", page.getTitleText());
    assertNotNull(page.getElementsById("root"));
    assertNotNull(
        page.getFirstByXPath(
            "//section[contains(@class, 'pf-v5-c-page__main-section pf-m-light')]"));
    return page;
  }

  private HtmlPage click(WebClient webClient, HtmlButton button) {

    try {
      button.click();
    } catch (IOException e) {
      fail("Unexpected error clicking button");
    }
    webClient.waitForBackgroundJavaScript(1000); // Adjust timeout as needed
    return (HtmlPage) button.getPage();
  }
}
