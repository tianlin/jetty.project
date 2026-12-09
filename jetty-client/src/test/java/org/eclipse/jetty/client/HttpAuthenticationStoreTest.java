//
//  ========================================================================
//  Copyright (c) 1995-2022 Mort Bay Consulting Pty Ltd and others.
//  ------------------------------------------------------------------------
//  All rights reserved. This program and the accompanying materials
//  are made available under the terms of the Eclipse Public License v1.0
//  and Apache License v2.0 which accompanies this distribution.
//
//      The Eclipse Public License is available at
//      http://www.eclipse.org/legal/epl-v10.html
//
//      The Apache License v2.0 is available at
//      http://www.opensource.org/licenses/apache2.0.php
//
//  You may elect to redistribute this code under either of these licenses.
//  ========================================================================
//

package org.eclipse.jetty.client;

import java.net.URI;

import org.eclipse.jetty.client.api.Authentication;
import org.eclipse.jetty.client.api.AuthenticationStore;
import org.eclipse.jetty.client.api.Request;
import org.eclipse.jetty.client.util.BasicAuthentication;
import org.eclipse.jetty.client.util.DigestAuthentication;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

public class HttpAuthenticationStoreTest
{
    @Test
    public void testFindAuthenticationWithDefaultHTTPPort() throws Exception
    {
        AuthenticationStore store = new HttpAuthenticationStore();

        URI uri1 = URI.create("http://host:80");
        URI uri2 = URI.create("http://host");
        String realm = "realm";
        store.addAuthentication(new BasicAuthentication(uri1, realm, "user", "password"));

        Authentication result = store.findAuthentication("Basic", uri2, realm);
        assertNotNull(result);

        store.clearAuthentications();

        // Flip the URIs.
        uri1 = URI.create("https://server/");
        uri2 = URI.create("https://server:443/path");
        store.addAuthentication(new DigestAuthentication(uri1, realm, "user", "password"));
        result = store.findAuthentication("Digest", uri2, realm);
        assertNotNull(result);
    }

    @Test
    public void testFindAuthenticationResultWithDefaultHTTPPort() throws Exception
    {
        AuthenticationStore store = new HttpAuthenticationStore();

        store.addAuthenticationResult(new Authentication.Result()
        {
            @Override
            public URI getURI()
            {
                return URI.create("http://host:80");
            }

            @Override
            public void apply(Request request)
            {
            }
        });

        URI uri2 = URI.create("http://host");
        Authentication.Result result = store.findAuthenticationResult(uri2);
        assertNotNull(result);

        store.clearAuthenticationResults();

        // Flip the URIs.
        store.addAuthenticationResult(new Authentication.Result()
        {
            @Override
            public URI getURI()
            {
                return URI.create("https://server/");
            }

            @Override
            public void apply(Request request)
            {
            }
        });

        uri2 = URI.create("https://server:443/path");
        result = store.findAuthenticationResult(uri2);
        assertNotNull(result);
    }

    /**
     * CVE-2026-76184: the paths must be compared in canonical form and at segment
     * boundaries, so that credentials are not applied outside of their scope.
     */
    @ParameterizedTest(name = "[{index}] registered={0} requested={1} matches={2}")
    @CsvSource({
        "http://host, http://host/any, true",
        "http://host/, http://host/any, true",
        "http://host/, http://HOST/any, true",
        "http://host/, http://host:80/any, true",
        "http://host/ctx/, http://host/ctx/, true",
        "http://host/ctx/, http://host/ctx, true",
        "http://host/ctx, http://host/ctx, true",
        "http://host/ctx, http://host/ctx/, true",
        "http://host/ctx, http://host/ctx/;j=1, true",
        "http://host/ctx, http://host/ctx?q=1, true",
        "http://host/ctx, http://host/ctx/?q=1, true",
        "http://host/ctx, http://host/ctx/path, true",
        "http://host/ctx, http://host/ctx//path, true",
        "http://host/ctx, http://host/c/../ctx/p, true",
        "http://host/ctx, http://host/ctx/p/../s, true",
        "http://host/ctx, http://host/ctx/./path, true",
        "http://host/ctx/~user, http://host/ctx/~user, true",
        "http://host/ctx/~user, http://host/ctx/%7Euser, true",
        "http://host/ctx%2Fp, http://host/ctx%2fp, true",
        "http://host/ctx%2Fp, http://host/ctx/p, false",
        "http://host/ctx, http://host/ctx2, false",
        "http://host/ctx/, http://host/ctx2, false",
        "http://host/ctx, http://host/ctx2/path, false",
        "http://host/ctx, http://host/c, false",
        "http://host/ctx, http://host/CTX, false",
        "http://host/ctx, http://host/ctx%2Fpath, false",
        "http://host/ctx, http://host/ctx/.., false",
        "http://host/ctx, http://host/ctx/../path, false",
        "http://host/ctx, http://host/ctx/..;/path, false",
        "http://host/ctx/path, http://host/ctx, false",
        "http://host/ctx/path, http://host/ctx/, false",
        "http://host/private/, http://host/private/../privateevil/collect, false",
        "http://host/ctx, http://host/ctx/%2e%2e/path, false",
        "http://host/ctx, http://host/ctx/%2E%2E;x/path, false",
        "http://host/ctx, http://host/../ctx/path, false",
        "http://host/ctx, http://other/ctx/path, false",
        "http://host/ctx, https://host/ctx/path, false",
        "http://host/ctx, http://host:8080/ctx/path, false"
    })
    public void testFindAuthenticationWithURI(String registered, String requested, boolean matches)
    {
        AuthenticationStore store = new HttpAuthenticationStore();

        URI uri1 = URI.create(registered);
        String realm = "realm";
        store.addAuthentication(new BasicAuthentication(uri1, realm, "user", "password"));
        store.addAuthenticationResult(new BasicAuthentication.BasicResult(uri1, "user", "password"));

        URI uri2 = URI.create(requested);
        Authentication authentication = store.findAuthentication("Basic", uri2, realm);
        Authentication.Result result = store.findAuthenticationResult(uri2);
        if (matches)
        {
            assertNotNull(authentication);
            assertNotNull(result);
        }
        else
        {
            assertNull(authentication);
            assertNull(result);
        }
    }
}
