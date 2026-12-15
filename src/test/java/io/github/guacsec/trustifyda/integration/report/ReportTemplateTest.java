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

package io.github.guacsec.trustifyda.integration.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.util.Map;
import java.util.Optional;

import org.apache.camel.Exchange;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

class ReportTemplateTest {

  private ReportTemplate template;
  private final ObjectMapper mapper = new ObjectMapper();

  @BeforeEach
  void setUp() {
    template = new ReportTemplate();
    template.cveIssuePathRegex = "https://example.com/issue/%s";
    template.remediationTemplate = "https://example.com/remediation/%s/%s";
    template.writeKey = Optional.empty();
    template.disabled = true;
    template.mapper = mapper;
  }

  @Test
  void appDataEscapesScriptEndTag() throws Exception {
    // Regression test: a literal "</script" in a string value (e.g. a CVE title) used to
    // terminate the inline <script> element, breaking the report (SyntaxError) and the
    // React app ("Cannot read properties of undefined (reading 'report')")
    var title =
        "Serialize JavaScript: Cross-site scripting (XSS) via unescaped </script at the end"
            + " of a serialized function body";
    var report = Map.of("issues", java.util.List.of(Map.of("title", title)));

    var params = template.setVariables(mock(Exchange.class), report, null, null, null);

    var appData = (String) params.get("appData");
    assertFalse(appData.contains("<"), "appData must not contain raw '<' characters");

    // the embedded data must stay valid JSON and round-trip the original value
    JsonNode node = mapper.readTree(appData);
    assertEquals(title, node.get("report").get("issues").get(0).get("title").asText());
  }

  @Test
  void appDataEscapesMarkupLikeSequences() throws Exception {
    var report = Map.of("payload", "</script><script>alert(1)</script><!-- <style> </style>");

    var params = template.setVariables(mock(Exchange.class), report, null, null, null);

    var appData = (String) params.get("appData");
    assertFalse(appData.contains("<"), "appData must not contain raw '<' characters");
    JsonNode node = mapper.readTree(appData);
    assertEquals(
        "</script><script>alert(1)</script><!-- <style> </style>",
        node.get("report").get("payload").asText());
  }

  @Test
  void appDataIsValidJsonForTypicalContent() throws Exception {
    var report = Map.of("scanned", Map.of("total", 1403), "note", "plain & simple \"quoted\"");

    var params = template.setVariables(mock(Exchange.class), report, null, null, null);

    var appData = (String) params.get("appData");
    assertTrue(mapper.readTree(appData).has("report"));
  }
}
