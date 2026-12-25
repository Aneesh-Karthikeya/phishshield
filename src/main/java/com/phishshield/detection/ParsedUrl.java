package com.phishshield.detection;

/**
 * The pieces of a URL, split by {@link UrlParser}.
 *
 * @param original       the trimmed text the user entered
 * @param scheme         protocol in lower case ("http", "https", "javascript" ...)
 * @param schemeProvided false when the user typed no protocol (http is then assumed)
 * @param opaque         true for URLs without a host, like "javascript:..." or "mailto:..."
 * @param userInfo       text before an '@' in the address part, or null
 * @param host           domain name or IP address in lower case ("" for opaque URLs)
 * @param port           port number, or -1 when none was given
 * @param invalidPort    true when the text after ':' was not a valid port number
 * @param path           path part ("/login"), may be empty
 * @param query          query string without '?', may be empty
 * @param fragment       fragment without '#', may be empty
 */
public record ParsedUrl(
        String original,
        String scheme,
        boolean schemeProvided,
        boolean opaque,
        String userInfo,
        String host,
        int port,
        boolean invalidPort,
        String path,
        String query,
        String fragment) {
}
