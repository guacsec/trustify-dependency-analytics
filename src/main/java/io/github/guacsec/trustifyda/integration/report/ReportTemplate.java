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

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import org.apache.camel.Body;
import org.apache.camel.Exchange;
import org.apache.camel.ExchangeProperty;
import org.eclipse.microprofile.config.Config;
import org.eclipse.microprofile.config.ConfigProvider;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.github.guacsec.trustifyda.integration.Constants;
import io.quarkus.runtime.annotations.RegisterForReflection;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

@RegisterForReflection
@ApplicationScoped
public class ReportTemplate {

  @ConfigProperty(name = "report.cve.issue.regex")
  String cveIssuePathRegex;

  @ConfigProperty(name = "report.remediation.template")
  String remediationTemplate;

  @ConfigProperty(name = Constants.TELEMETRY_WRITE_KEY)
  Optional<String> writeKey;

  @ConfigProperty(name = "telemetry.disabled", defaultValue = "false")
  Boolean disabled;

  @Inject ObjectMapper mapper;

  public Map<String, Object> setVariables(
      Exchange exchange,
      @Body Object report,
      @ExchangeProperty(Constants.ANONYMOUS_ID_PROPERTY) String anonymousId,
      @ExchangeProperty(Constants.TRUST_DA_TOKEN_HEADER) String userId,
      @ExchangeProperty(Constants.TRUST_DA_SOURCE_HEADER) String rhdaSource)
      throws JsonMappingException, JsonProcessingException, IOException {

    Map<String, Object> params = new HashMap<>();
    params.put("report", report);
    params.put("cveIssueTemplate", cveIssuePathRegex);
    params.put("remediationTemplate", remediationTemplate);
    params.put("imageMapping", "[]");
    params.put("rhdaSource", rhdaSource);
    getBrandingConfig()
        .ifPresent(config -> params.put("brandingConfig", getBrandingConfigMap(config)));
    ConfigProvider.getConfig()
        .getOptionalValue("branding.advisory-issue-template", String.class)
        .filter(t -> !t.isEmpty())
        .ifPresent(t -> params.put("advisoryIssueTemplate", t));
    if (!disabled && writeKey.isPresent()) {
      params.put("userId", userId);
      params.put("anonymousId", anonymousId);
      params.put("writeKey", writeKey.get());
    }

    var appData = mapper.writeValueAsString(params);
    params.put("appData", sanitize(appData));

    return params;
  }

  private String sanitize(String report) {
    // Escape "<" so markup-like sequences inside string values (e.g. "</script>") cannot
    // terminate the enclosing <script> element or open an HTML comment. "\\u003c" is a valid
    // escape in both JSON and JavaScript string literals, so the embedded data is unaffected.
    String sanitizedReport = report.replace("<", "\\u003c");
    // U+2028/U+2029 are valid in JSON but terminate JavaScript string literals in older engines
    sanitizedReport = sanitizedReport.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029");
    sanitizedReport = sanitizedReport.replace("%40", "");
    return sanitizedReport;
  }

  private Optional<BrandingConfig> getBrandingConfig() {
    try {
      Config config = ConfigProvider.getConfig();
      return config
          .getOptionalValue("branding.display-name", String.class)
          .filter(displayName -> !displayName.isEmpty())
          .map(
              displayName ->
                  new BrandingConfigImpl(
                      displayName,
                      config.getOptionalValue("branding.explore-url", String.class).orElse(""),
                      config.getOptionalValue("branding.explore-title", String.class).orElse(""),
                      config
                          .getOptionalValue("branding.explore-description", String.class)
                          .orElse(""),
                      config
                          .getOptionalValue("branding.image-recommendation", String.class)
                          .orElse(""),
                      config
                          .getOptionalValue("branding.image-remediation-link", String.class)
                          .orElse(""),
                      config
                          .getOptionalValue("branding.advisory-issue-template", String.class)
                          .orElse("")));
    } catch (Exception e) {
      return Optional.empty();
    }
  }

  private Map<String, String> getBrandingConfigMap(BrandingConfig config) {
    Map<String, String> branding = new HashMap<>();
    branding.put("displayName", config.displayName());
    branding.put("exploreUrl", config.exploreUrl());
    branding.put("exploreTitle", config.exploreTitle());
    branding.put("exploreDescription", config.exploreDescription());
    branding.put("imageRecommendation", config.imageRecommendation());
    branding.put("imageRecommendationLink", config.imageRecommendationLink());
    if (!config.advisoryIssueTemplate().isEmpty()) {
      branding.put("advisoryIssueTemplate", config.advisoryIssueTemplate());
    }
    return branding;
  }

  @RegisterForReflection
  private static class BrandingConfigImpl implements BrandingConfig {
    private final String displayName;
    private final String exploreUrl;
    private final String exploreTitle;
    private final String exploreDescription;
    private final String imageRecommendation;
    private final String imageRecommendationLink;
    private final String advisoryIssueTemplate;

    public BrandingConfigImpl(
        String displayName,
        String exploreUrl,
        String exploreTitle,
        String exploreDescription,
        String imageRecommendation,
        String imageRecommendationLink,
        String advisoryIssueTemplate) {
      this.displayName = displayName;
      this.exploreUrl = exploreUrl;
      this.exploreTitle = exploreTitle;
      this.exploreDescription = exploreDescription;
      this.imageRecommendation = imageRecommendation;
      this.imageRecommendationLink = imageRecommendationLink;
      this.advisoryIssueTemplate = advisoryIssueTemplate;
    }

    @Override
    public String displayName() {
      return displayName;
    }

    @Override
    public String exploreUrl() {
      return exploreUrl;
    }

    @Override
    public String exploreTitle() {
      return exploreTitle;
    }

    @Override
    public String exploreDescription() {
      return exploreDescription;
    }

    @Override
    public String imageRecommendation() {
      return imageRecommendation;
    }

    @Override
    public String imageRecommendationLink() {
      return imageRecommendationLink;
    }

    @Override
    public String advisoryIssueTemplate() {
      return advisoryIssueTemplate;
    }
  }

  @RegisterForReflection
  public static record IssueLinkFormatter(String issuePathRegex) {

    public String format(String id) {
      return String.format(issuePathRegex, id, id);
    }
  }
}
