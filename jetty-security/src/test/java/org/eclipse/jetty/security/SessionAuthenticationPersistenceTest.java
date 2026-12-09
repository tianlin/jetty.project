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

package org.eclipse.jetty.security;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.servlet.ServletRequest;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.eclipse.jetty.security.authentication.FormAuthenticator;
import org.eclipse.jetty.security.authentication.SessionAuthentication;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.UserIdentity;
import org.eclipse.jetty.server.handler.AbstractHandler;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.server.session.SessionHandler;
import org.eclipse.jetty.util.security.Constraint;
import org.eclipse.jetty.util.security.Password;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CVE-2026-19864: the credentials used to authenticate must not be written
 * to the session store, unless explicitly configured to do so.
 */
public class SessionAuthenticationPersistenceTest
{
    private static final String PASSWORD = "secret-password";
    // A SessionAuthentication for user "foo" with credentials "legacy-password",
    // serialized by a version of Jetty that always persisted the credentials.
    private static final String LEGACY_SESSION_AUTHENTICATION = "rO0ABXNyAD9vcmcuZWNsaXBzZS5qZXR0eS5zZWN1cml0eS5hdXRoZW50aWNhdGlvbi5TZXNzaW9uQXV0aGVudGljYXRpb26/kAmTsMe9bgIAAkwADF9jcmVkZW50aWFsc3QAEkxqYXZhL2xhbmcvT2JqZWN0O0wABV9uYW1ldAASTGphdmEvbGFuZy9TdHJpbmc7eHIANW9yZy5lY2xpcHNlLmpldHR5LnNlY3VyaXR5LkFic3RyYWN0VXNlckF1dGhlbnRpY2F0aW9uqLP3yHG88DUCAAFMAAdfbWV0aG9kcQB+AAJ4cHQABEZPUk10AA9sZWdhY3ktcGFzc3dvcmR0AANmb28=";

    private Server _server;
    private LocalConnector _connector;
    private ContextHandler _contextHandler;
    private ConstraintSecurityHandler _security;
    private CountingLoginService _loginService;

    private static class CountingLoginService extends TestLoginService
    {
        private final AtomicInteger logins = new AtomicInteger();

        private CountingLoginService()
        {
            super("SessionAuthTest");
        }

        @Override
        public UserIdentity login(String username, Object credentials, ServletRequest request)
        {
            logins.incrementAndGet();
            return super.login(username, credentials, request);
        }
    }

    @BeforeEach
    public void prepare()
    {
        _server = new Server();
        _connector = new LocalConnector(_server);
        _server.addConnector(_connector);
        _contextHandler = new ContextHandler("/ctx");
        _server.setHandler(_contextHandler);
        SessionHandler sessionHandler = new SessionHandler();
        _contextHandler.setHandler(sessionHandler);
        _security = new ConstraintSecurityHandler();
        sessionHandler.setHandler(_security);

        _loginService = new CountingLoginService();
        _loginService.putUser("foo", new Password(PASSWORD), new String[]{"boss", "worker"});
        _loginService.putUser("legacy", new Password("legacy-password"), new String[]{"boss"});
        _security.setLoginService(_loginService);
        _security.setAuthenticator(new FormAuthenticator("/login", "/error", false));
        _security.setRealmName("SessionAuthTest");
    }

    @AfterEach
    public void dispose() throws Exception
    {
        _server.stop();
    }

    private byte[] serialize(Object object) throws IOException
    {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos))
        {
            oos.writeObject(object);
        }
        return baos.toByteArray();
    }

    /**
     * Deserializes within the scope of the context, like the session stores do.
     */
    private Object deserialize(byte[] bytes) throws Exception
    {
        AtomicReference<Object> result = new AtomicReference<>();
        AtomicReference<Exception> failure = new AtomicReference<>();
        _contextHandler.handle(() ->
        {
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes)))
            {
                result.set(ois.readObject());
            }
            catch (Exception x)
            {
                failure.set(x);
            }
        });
        if (failure.get() != null)
            throw failure.get();
        return result.get();
    }

    private static String asString(byte[] bytes)
    {
        return new String(bytes, StandardCharsets.ISO_8859_1);
    }

    @Test
    public void testCredentialsAreNotSerializedByDefault() throws Exception
    {
        _server.start();
        UserIdentity user = _loginService.login("foo", PASSWORD, null);
        assertNotNull(user);

        byte[] bytes = serialize(new SessionAuthentication(Constraint.__FORM_AUTH, user, PASSWORD));

        assertThat(asString(bytes), not(containsString(PASSWORD)));
    }

    @Test
    public void testRestoredWithoutLoginByDefault() throws Exception
    {
        _server.start();
        UserIdentity user = _loginService.login("foo", PASSWORD, null);
        byte[] bytes = serialize(new SessionAuthentication(Constraint.__FORM_AUTH, user, PASSWORD));
        int logins = _loginService.logins.get();

        SessionAuthentication restored = (SessionAuthentication)deserialize(bytes);

        // The authentication is restored with the user name and
        // the roles it had, without asking the LoginService again.
        assertEquals(logins, _loginService.logins.get());
        assertEquals(Constraint.__FORM_AUTH, restored.getAuthMethod());
        UserIdentity identity = restored.getUserIdentity();
        assertNotNull(identity);
        assertEquals("foo", identity.getUserPrincipal().getName());
        assertNotNull(identity.getSubject());
        assertTrue(restored.isUserInRole(null, "boss"));
        assertTrue(restored.isUserInRole(null, "worker"));
        assertFalse(restored.isUserInRole(null, "other"));
        // No credentials are available in the restored identity.
        assertThat(identity.getUserPrincipal(), instanceOf(NamePrincipal.class));
        assertTrue(identity.getSubject().getPrivateCredentials().isEmpty());
    }

    @Test
    public void testLegacySerializationIsRestoredWithLogin() throws Exception
    {
        _loginService.putUser("foo", new Password("legacy-password"), new String[]{"boss", "worker"});
        _server.start();
        byte[] bytes = Base64.getDecoder().decode(LEGACY_SESSION_AUTHENTICATION);
        int logins = _loginService.logins.get();

        SessionAuthentication restored = (SessionAuthentication)deserialize(bytes);

        // The roles are not in the legacy format, so the LoginService is asked to login.
        assertEquals(logins + 1, _loginService.logins.get());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertTrue(restored.isUserInRole(null, "boss"));
        assertTrue(restored.isUserInRole(null, "worker"));
    }

    @Test
    public void testLegacySerializationIsMigratedWhenSerializedAgain() throws Exception
    {
        _loginService.putUser("foo", new Password("legacy-password"), new String[]{"boss", "worker"});
        _server.start();
        SessionAuthentication legacy = (SessionAuthentication)deserialize(Base64.getDecoder().decode(LEGACY_SESSION_AUTHENTICATION));

        // The session store writes the session again, for example at the end of the request.
        byte[] bytes = serialize(legacy);
        assertThat(asString(bytes), not(containsString("legacy-password")));
        int logins = _loginService.logins.get();

        SessionAuthentication restored = (SessionAuthentication)deserialize(bytes);

        // Restored with the roles that were written, without the credentials and without login.
        assertEquals(logins, _loginService.logins.get());
        UserIdentity identity = restored.getUserIdentity();
        assertEquals("foo", identity.getUserPrincipal().getName());
        assertTrue(restored.isUserInRole(null, "boss"));
        assertTrue(restored.isUserInRole(null, "worker"));
        assertFalse(restored.isUserInRole(null, "other"));
    }

    @Test
    public void testPersistAuthenticationCredentials() throws Exception
    {
        _security.setPersistAuthenticationCredentials(true);
        _server.start();
        UserIdentity user = _loginService.login("foo", PASSWORD, null);

        byte[] bytes = serialize(new SessionAuthentication(Constraint.__FORM_AUTH, user, PASSWORD, true));
        assertThat(asString(bytes), containsString(PASSWORD));
        int logins = _loginService.logins.get();

        SessionAuthentication restored = (SessionAuthentication)deserialize(bytes);

        // The LoginService is asked to login again with the persisted credentials.
        assertEquals(logins + 1, _loginService.logins.get());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertTrue(restored.isUserInRole(null, "boss"));
        assertThat(restored.getUserIdentity().getUserPrincipal(), not(instanceOf(NamePrincipal.class)));
    }

    @Test
    public void testPersistAuthenticationCredentialsCannotBeSetWhenStarted() throws Exception
    {
        assertFalse(_security.isPersistAuthenticationCredentials());
        _server.start();
        assertThrows(IllegalStateException.class, () -> _security.setPersistAuthenticationCredentials(true));
        assertFalse(_security.isPersistAuthenticationCredentials());
    }

    @Test
    public void testFullValidateOfRestoredAuthentication() throws Exception
    {
        _loginService.setFullValidate(true);
        _server.start();
        UserIdentity user = _loginService.login("foo", PASSWORD, null);
        byte[] bytes = serialize(new SessionAuthentication(Constraint.__FORM_AUTH, user, PASSWORD));

        SessionAuthentication restored = (SessionAuthentication)deserialize(bytes);

        // The restored identity has no credentials to validate against the
        // user store: it is not valid, so that the user has to login again.
        assertFalse(_loginService.validate(restored.getUserIdentity()));
    }

    private SessionAuthentication formLogin() throws Exception
    {
        AtomicReference<Object> sessionAuthentication = new AtomicReference<>();
        _security.setHandler(new AbstractHandler()
        {
            @Override
            public void handle(String target, Request baseRequest, HttpServletRequest request, HttpServletResponse response)
            {
                baseRequest.setHandled(true);
                HttpSession session = request.getSession(false);
                if (session != null)
                    sessionAuthentication.set(session.getAttribute(SessionAuthentication.__J_AUTHENTICATED));
            }
        });
        Constraint constraint = new Constraint();
        constraint.setAuthenticate(true);
        constraint.setRoles(new String[]{"boss"});
        ConstraintMapping mapping = new ConstraintMapping();
        mapping.setPathSpec("/auth/*");
        mapping.setConstraint(constraint);
        _security.setConstraintMappings(Collections.singletonList(mapping), Collections.singleton("boss"));
        _server.start();

        String response = _connector.getResponse("GET /ctx/auth/info HTTP/1.0\r\n\r\n");
        assertThat(response, containsString(" 302 Found"));
        String session = response.substring(response.indexOf("JSESSIONID=") + 11, response.indexOf("; Path=/ctx"));

        String form = "j_username=foo&j_password=" + PASSWORD;
        response = _connector.getResponse("POST /ctx/j_security_check HTTP/1.0\r\n" +
            "Cookie: JSESSIONID=" + session + "\r\n" +
            "Content-Type: application/x-www-form-urlencoded\r\n" +
            "Content-Length: " + form.length() + "\r\n" +
            "\r\n" +
            form);
        assertThat(response, startsWith("HTTP/1.1 302 "));
        session = response.substring(response.indexOf("JSESSIONID=") + 11, response.indexOf("; Path=/ctx"));

        response = _connector.getResponse("GET /ctx/auth/info HTTP/1.0\r\n" +
            "Cookie: JSESSIONID=" + session + "\r\n" +
            "\r\n");
        assertThat(response, startsWith("HTTP/1.1 200 "));

        assertThat(sessionAuthentication.get(), instanceOf(SessionAuthentication.class));
        return (SessionAuthentication)sessionAuthentication.get();
    }

    @Test
    public void testFormAuthenticationDoesNotPersistPasswordByDefault() throws Exception
    {
        SessionAuthentication authentication = formLogin();

        byte[] bytes = serialize(authentication);
        assertThat(asString(bytes), not(containsString(PASSWORD)));

        int logins = _loginService.logins.get();
        SessionAuthentication restored = (SessionAuthentication)deserialize(bytes);
        assertEquals(logins, _loginService.logins.get());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertTrue(restored.isUserInRole(null, "boss"));
    }

    @Test
    public void testFormAuthenticationPersistsPasswordWhenConfigured() throws Exception
    {
        _security.setPersistAuthenticationCredentials(true);
        SessionAuthentication authentication = formLogin();

        byte[] bytes = serialize(authentication);
        assertThat(asString(bytes), containsString(PASSWORD));

        int logins = _loginService.logins.get();
        SessionAuthentication restored = (SessionAuthentication)deserialize(bytes);
        assertEquals(logins + 1, _loginService.logins.get());
        assertTrue(restored.isUserInRole(null, "boss"));
    }
}
