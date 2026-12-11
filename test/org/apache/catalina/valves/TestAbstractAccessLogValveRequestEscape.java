/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.valves;

import java.io.CharArrayWriter;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Set;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Request;
import org.apache.tomcat.util.http.Method;
import org.apache.tomcat.util.json.JSONParser;

/**
 * The request URI and query string are attacker controlled. When the Connector is configured with non-default
 * relaxedPathChars and/or relaxedQueryChars they may contain characters such as {@code "} and {@code \} which must be
 * escaped when written to the access log via %r, %q and %U else they can be used to break the log format or, for the
 * JSON access log, to inject arbitrary JSON.
 */
public class TestAbstractAccessLogValveRequestEscape {

    private static final String PROTOCOL = "HTTP/1.1";

    private static final String URI = "/foo\"bar\\baz\r\nqux";
    private static final String URI_ESCAPED = "/foo\\\"bar\\\\baz\\r\\nqux";

    private static final String QUERY = "a=\"1\"\r\nb=\\2";
    private static final String QUERY_ESCAPED = "a=\\\"1\\\"\\r\\nb=\\\\2";

    private static final String JSON_INJECTION = "\",\"injected\":\"evil";


    @Test
    public void testRequestElementEscapesUriAndQuery() {
        Request request = createRequest(URI, QUERY);
        Assert.assertEquals(Method.GET + " " + URI_ESCAPED + "?" + QUERY_ESCAPED + " " + PROTOCOL,
                format(new AbstractAccessLogValve.RequestElement(), request));
    }


    @Test
    public void testQueryElementEscapesQuery() {
        Request request = createRequest(URI, QUERY);
        Assert.assertEquals("?" + QUERY_ESCAPED, format(new AbstractAccessLogValve.QueryElement(), request));
    }


    @Test
    public void testRequestURIElementEscapesUri() {
        Request request = createRequest(URI, QUERY);
        Assert.assertEquals(URI_ESCAPED, format(new AbstractAccessLogValve.RequestURIElement(), request));
    }


    @Test
    public void testEmptyQueryString() {
        Request request = createRequest("/", "");
        Assert.assertEquals(Method.GET + " /? " + PROTOCOL,
                format(new AbstractAccessLogValve.RequestElement(), request));
        Assert.assertEquals("?", format(new AbstractAccessLogValve.QueryElement(), request));
    }


    @Test
    public void testNoQueryString() {
        Request request = createRequest("/", null);
        Assert.assertEquals(Method.GET + " / " + PROTOCOL,
                format(new AbstractAccessLogValve.RequestElement(), request));
        Assert.assertEquals("", format(new AbstractAccessLogValve.QueryElement(), request));
    }


    @Test
    public void testQuotedRequestLineCannotBeTerminated() {
        TesterFormattingAccessLogValve valve = new TesterFormattingAccessLogValve();
        valve.setPattern("\"%r\" %U %q");

        Request request = createRequest(URI, QUERY);
        String result = valve.format(request);

        Assert.assertEquals("\"" + Method.GET + " " + URI_ESCAPED + "?" + QUERY_ESCAPED + " " + PROTOCOL + "\" " +
                URI_ESCAPED + " ?" + QUERY_ESCAPED, result);
        Assert.assertEquals(-1, result.indexOf('\r'));
        Assert.assertEquals(-1, result.indexOf('\n'));
    }


    @Test
    public void testJsonInjection() throws Exception {
        TesterFormattingJsonAccessLogValve valve = new TesterFormattingJsonAccessLogValve();
        valve.setPattern("%r %q %U");

        Request request = createRequest("/x" + JSON_INJECTION, "q" + JSON_INJECTION);
        String result = valve.format(request);

        LinkedHashMap<String,Object> json = new JSONParser(result).parseObject();
        Set<String> expectedKeys = new LinkedHashSet<>(Arrays.asList("request", "query", "path"));
        Assert.assertEquals("Unexpected keys in access log entry " + result, expectedKeys, json.keySet());
        Assert.assertEquals(Method.GET + " /x\\\",\\\"injected\\\":\\\"evil?q\\\",\\\"injected\\\":\\\"evil " +
                PROTOCOL, json.get("request"));
        Assert.assertEquals("?q\\\",\\\"injected\\\":\\\"evil", json.get("query"));
        Assert.assertEquals("/x\\\",\\\"injected\\\":\\\"evil", json.get("path"));
    }


    private static Request createRequest(String uri, String query) {
        org.apache.coyote.Request coyoteRequest = new org.apache.coyote.Request();
        coyoteRequest.setMethod(Method.GET);
        coyoteRequest.requestURI().setString(uri);
        if (query != null) {
            coyoteRequest.queryString().setString(query);
        }
        coyoteRequest.protocol().setString(PROTOCOL);
        Request request = new Request(null);
        request.setCoyoteRequest(coyoteRequest);
        return request;
    }


    private static String format(AbstractAccessLogValve.AccessLogElement element, Request request) {
        CharArrayWriter buf = new CharArrayWriter();
        element.addElement(buf, request, null, 0);
        return buf.toString();
    }


    private static String format(AbstractAccessLogValve.AccessLogElement[] elements, Request request) {
        CharArrayWriter buf = new CharArrayWriter();
        for (AbstractAccessLogValve.AccessLogElement element : elements) {
            element.addElement(buf, request, null, 0);
        }
        return buf.toString();
    }


    private static final class TesterFormattingAccessLogValve extends AbstractAccessLogValve {

        String format(Request request) {
            return TestAbstractAccessLogValveRequestEscape.format(logElements, request);
        }

        @Override
        protected void log(CharArrayWriter message) {
            // NO-OP
        }
    }


    private static final class TesterFormattingJsonAccessLogValve extends JsonAccessLogValve {

        String format(Request request) {
            return TestAbstractAccessLogValveRequestEscape.format(logElements, request);
        }
    }
}
