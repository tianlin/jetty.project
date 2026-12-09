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

package org.eclipse.jetty.security.jaspi.modules;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import javax.security.auth.Subject;
import javax.security.auth.message.AuthStatus;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.eclipse.jetty.security.ConstraintSecurityHandler;
import org.eclipse.jetty.security.HashLoginService;
import org.eclipse.jetty.security.UserStore;
import org.eclipse.jetty.security.authentication.BasicAuthenticator;
import org.eclipse.jetty.security.authentication.SessionAuthentication;
import org.eclipse.jetty.security.jaspi.JaspiMessageInfo;
import org.eclipse.jetty.security.jaspi.ServletCallbackHandler;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.handler.AbstractHandler;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.server.session.SessionHandler;
import org.eclipse.jetty.util.security.Password;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.startsWith;

/**
 * CVE-2026-19864: FormAuthModule must not persist the password with the session unless
 * configured to do so, and must accept an authentication restored from the session store.
 */
public class FormAuthModuleTest
{
    private static final String PASSWORD = "secret-password";

    private Server _server;
    private LocalConnector _connector;
    private ConstraintSecurityHandler _security;

    @BeforeEach
    public void prepare()
    {
        _server = new Server();
        _connector = new LocalConnector(_server);
        _server.addConnector(_connector);
        ContextHandler context = new ContextHandler("/ctx");
        _server.setHandler(context);
        SessionHandler sessionHandler = new SessionHandler();
        context.setHandler(sessionHandler);

        HashLoginService loginService = new HashLoginService("TestRealm");
        UserStore userStore = new UserStore();
        userStore.addUser("user", new Password(PASSWORD), new String[]{"users"});
        loginService.setUserStore(userStore);
        _server.addBean(loginService);

        _security = new ConstraintSecurityHandler();
        sessionHandler.setHandler(_security);
        _security.setLoginService(loginService);
        _security.setAuthenticator(new BasicAuthenticator());

        FormAuthModule module = new FormAuthModule(new ServletCallbackHandler(loginService), "/login", "/error");
        _security.setHandler(new AbstractHandler()
        {
            @Override
            public void handle(String target, Request baseRequest, HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException
            {
                baseRequest.setHandled(true);
                try
                {
                    StringBuilder result = new StringBuilder();
                    if ("true".equals(request.getParameter("restore")))
                    {
                        // Do what a session store does when it persists and then loads the session.
                        HttpSession session = request.getSession(false);
                        Object authentication = session.getAttribute(SessionAuthentication.__J_AUTHENTICATED);
                        ByteArrayOutputStream baos = new ByteArrayOutputStream();
                        try (ObjectOutputStream oos = new ObjectOutputStream(baos))
                        {
                            oos.writeObject(authentication);
                        }
                        byte[] bytes = baos.toByteArray();
                        boolean password = new String(bytes, StandardCharsets.ISO_8859_1).contains(PASSWORD);
                        result.append("passwordSerialized=").append(password).append(";");
                        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes)))
                        {
                            session.setAttribute(SessionAuthentication.__J_AUTHENTICATED, ois.readObject());
                        }
                    }
                    AuthStatus status = module.validateRequest(new JaspiMessageInfo(request, response, true), new Subject(), null);
                    result.append("status=").append(status).append(";");
                    if (!response.isCommitted())
                        response.getWriter().print(result);
                }
                catch (Exception x)
                {
                    throw new ServletException(x);
                }
            }
        });
    }

    @AfterEach
    public void dispose() throws Exception
    {
        _server.stop();
    }

    private String login() throws Exception
    {
        String response = _connector.getResponse("GET /ctx/page HTTP/1.0\r\n\r\n");
        assertThat(response, containsString("JSESSIONID="));
        String session = response.substring(response.indexOf("JSESSIONID=") + 11, response.indexOf("; Path=/ctx"));

        String form = "j_username=user&j_password=" + PASSWORD;
        response = _connector.getResponse("POST /ctx/j_security_check HTTP/1.0\r\n" +
            "Cookie: JSESSIONID=" + session + "\r\n" +
            "Content-Type: application/x-www-form-urlencoded\r\n" +
            "Content-Length: " + form.length() + "\r\n" +
            "\r\n" +
            form);
        assertThat(response, startsWith("HTTP/1.1 302 "));
        if (response.contains("JSESSIONID="))
            session = response.substring(response.indexOf("JSESSIONID=") + 11, response.indexOf("; Path=/ctx"));
        return session;
    }

    private String get(String uri, String session) throws Exception
    {
        return _connector.getResponse("GET " + uri + " HTTP/1.0\r\n" +
            "Cookie: JSESSIONID=" + session + "\r\n" +
            "\r\n");
    }

    @Test
    public void testSessionAuthenticationIsAccepted() throws Exception
    {
        _server.start();
        String session = login();

        String response = get("/ctx/page", session);
        assertThat(response, startsWith("HTTP/1.1 200 "));
        assertThat(response, containsString("status=" + AuthStatus.SUCCESS + ";"));
    }

    @Test
    public void testRestoredSessionAuthenticationIsAccepted() throws Exception
    {
        _server.start();
        String session = login();

        String response = get("/ctx/page?restore=true", session);
        assertThat(response, startsWith("HTTP/1.1 200 "));
        assertThat(response, containsString("passwordSerialized=false;"));
        assertThat(response, containsString("status=" + AuthStatus.SUCCESS + ";"));

        // And again, without restoring.
        response = get("/ctx/page", session);
        assertThat(response, containsString("status=" + AuthStatus.SUCCESS + ";"));
    }

    @Test
    public void testRestoredSessionAuthenticationWithPersistedCredentials() throws Exception
    {
        _security.setPersistAuthenticationCredentials(true);
        _server.start();
        String session = login();

        String response = get("/ctx/page?restore=true", session);
        assertThat(response, startsWith("HTTP/1.1 200 "));
        assertThat(response, containsString("passwordSerialized=true;"));
        assertThat(response, containsString("status=" + AuthStatus.SUCCESS + ";"));
    }
}
