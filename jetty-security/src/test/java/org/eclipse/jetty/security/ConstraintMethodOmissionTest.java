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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.util.security.Constraint;
import org.hamcrest.Matcher;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests of constraints with http-method-omission, for
 * CVE-2026-18659 (a request method that is a substring of an omitted method
 * bypassed the constraint) and CVE-2026-18662 (a constraint replaced, rather
 * than being combined with, a previous constraint with the same omissions).
 */
public class ConstraintMethodOmissionTest
{
    private Server _server;
    private ConstraintSecurityHandler _security;

    @BeforeEach
    public void prepare()
    {
        _server = new Server();
        _security = newSecurityHandler(_server);
    }

    @AfterEach
    public void dispose() throws Exception
    {
        _server.stop();
    }

    private static ConstraintSecurityHandler newSecurityHandler(Server server)
    {
        ContextHandler contextHandler = new ContextHandler("/ctx");
        server.setHandler(contextHandler);
        ConstraintSecurityHandler security = new ConstraintSecurityHandler();
        contextHandler.setHandler(security);
        return security;
    }

    private static ConstraintMapping newMapping(String pathSpec, Constraint constraint)
    {
        ConstraintMapping mapping = new ConstraintMapping();
        mapping.setPathSpec(pathSpec);
        mapping.setConstraint(constraint);
        return mapping;
    }

    private static ConstraintMapping newOmissionMapping(String pathSpec, Constraint constraint, String... omissions)
    {
        ConstraintMapping mapping = newMapping(pathSpec, constraint);
        mapping.setMethodOmissions(omissions);
        return mapping;
    }

    private static ConstraintMapping newMethodMapping(String pathSpec, Constraint constraint, String method)
    {
        ConstraintMapping mapping = newMapping(pathSpec, constraint);
        mapping.setMethod(method);
        return mapping;
    }

    private static Constraint newForbidConstraint()
    {
        // An auth-constraint with no roles: access is forbidden.
        Constraint constraint = new Constraint();
        constraint.setAuthenticate(true);
        constraint.setName("forbidden");
        return constraint;
    }

    private static Constraint newAllowConstraint()
    {
        // No auth-constraint: access is allowed.
        Constraint constraint = new Constraint();
        constraint.setAuthenticate(false);
        constraint.setName("allowed");
        return constraint;
    }

    public static Stream<Arguments> servletSpecCombinedConstraintExampleCases()
    {
        return Stream.of(
            // Test the Table 13-4 "Security Constraint Table" url-pattern of "/*"
            Arguments.of("PUT", "/foo", true, true, is(empty()), is(not(UserDataConstraint.Confidential))),
            Arguments.of("GET", "/foo", false, false, null, null),
            Arguments.of("POST", "/foo", false, false, null, null),
            // Test the Table 13-4 "Security Constraint Table" url-pattern of "/acme/wholesale/*"
            Arguments.of("PUT", "/acme/wholesale/foo", true, false, contains("SALESCLERK"), is(not(UserDataConstraint.Confidential))),
            Arguments.of("GET", "/acme/wholesale/foo", true, false, containsInAnyOrder("CONTRACTOR", "SALESCLERK"), is(not(UserDataConstraint.Confidential))),
            Arguments.of("POST", "/acme/wholesale/foo", true, false, contains("CONTRACTOR"), is(UserDataConstraint.Confidential)),
            // Test the Table 13-4 "Security Constraint Table" url-pattern of "/acme/retail/*"
            Arguments.of("PUT", "/acme/retail/foo", true, true, is(empty()), is(not(UserDataConstraint.Confidential))),
            Arguments.of("GET", "/acme/retail/foo", true, false, containsInAnyOrder("CONTRACTOR", "HOMEOWNER"), is(not(UserDataConstraint.Confidential))),
            Arguments.of("POST", "/acme/retail/foo", true, false, containsInAnyOrder("CONTRACTOR", "HOMEOWNER"), is(not(UserDataConstraint.Confidential)))
        );
    }

    /**
     * Replication of the constraint combination example of the Servlet Spec 13.8.1 "Combining Constraints".
     */
    @ParameterizedTest
    @MethodSource("servletSpecCombinedConstraintExampleCases")
    public void testServletSpecCombinedConstraintsExamples(String httpMethod, String requestPath,
                                                           boolean expectedIsChecked,
                                                           boolean expectedForbidden,
                                                           Matcher<Set<String>> rolesMatcher,
                                                           Matcher<UserDataConstraint> dataConstraintMatcher) throws Exception
    {
        List<ConstraintMapping> mappings = new ArrayList<>();

        // "precluded methods": all methods but GET and POST are forbidden on the 3 url-patterns.
        Constraint forbidConstraint = newForbidConstraint();
        for (String pathSpec : Arrays.asList("/*", "/acme/wholesale/*", "/acme/retail/*"))
        {
            mappings.add(newOmissionMapping(pathSpec, forbidConstraint, "GET", "POST"));
        }

        // "wholesale": GET and PUT of /acme/wholesale/* require SALESCLERK.
        Constraint wholesaleConstraint = new Constraint();
        wholesaleConstraint.setAuthenticate(true);
        wholesaleConstraint.setRoles(new String[]{"SALESCLERK"});
        for (String method : Arrays.asList("GET", "PUT"))
        {
            mappings.add(newMethodMapping("/acme/wholesale/*", wholesaleConstraint, method));
        }

        // "wholesale 2": GET and POST of /acme/wholesale/* require CONTRACTOR, and are confidential.
        Constraint wholesale2Constraint = new Constraint();
        wholesale2Constraint.setAuthenticate(true);
        wholesale2Constraint.setRoles(new String[]{"CONTRACTOR"});
        wholesale2Constraint.setDataConstraint(Constraint.DC_CONFIDENTIAL);
        for (String method : Arrays.asList("GET", "POST"))
        {
            mappings.add(newMethodMapping("/acme/wholesale/*", wholesale2Constraint, method));
        }

        // "retail": GET and POST of /acme/retail/* require CONTRACTOR or HOMEOWNER.
        Constraint retailConstraint = new Constraint();
        retailConstraint.setAuthenticate(true);
        retailConstraint.setRoles(new String[]{"CONTRACTOR", "HOMEOWNER"});
        for (String method : Arrays.asList("GET", "POST"))
        {
            mappings.add(newMethodMapping("/acme/retail/*", retailConstraint, method));
        }

        Set<String> knownRoles = new HashSet<>(Arrays.asList("SALESCLERK", "CONTRACTOR", "HOMEOWNER"));
        _security.setConstraintMappings(mappings, knownRoles);
        _server.start();

        String message = httpMethod + " " + requestPath;
        RoleInfo roleInfo = _security.prepareConstraintInfo(requestPath, httpMethod);
        assertThat(message + " roleInfo isChecked", roleInfo.isChecked(), is(expectedIsChecked));
        if (roleInfo.isChecked())
        {
            assertThat(message + " forbidden", roleInfo.isForbidden(), is(expectedForbidden));
            assertThat(message + " roles", roleInfo.getRoles(), rolesMatcher);
            assertThat(message + " user data constraint", roleInfo.getUserDataConstraint(), dataConstraintMatcher);
        }
    }

    public static Stream<Arguments> singleMethodOmissionCases()
    {
        // The omitted method, the request method, whether the constraint applies to the request.
        return Stream.of(
            // Try some RFC9110 standardized method declarations
            Arguments.of("GET", "GET", false),
            Arguments.of("GET", "PUT", true),
            Arguments.of("GET", "POST", true),
            Arguments.of("GET", "DELETE", true),
            // Try some WebDav methods
            Arguments.of("PATCH", "PATCH", false),
            Arguments.of("PATCH", "PROPPATCH", true),
            Arguments.of("PATCH", "ORDERPATCH", true),
            Arguments.of("PATCH", "PROPFIND", true),
            Arguments.of("PATCH", "MKCOL", true),
            Arguments.of("MKCOL", "MKCOL", false),
            // The request method is a substring of the omitted method
            Arguments.of("PROPPATCH", "PATCH", true),
            Arguments.of("PROPPATCH", "PROP", true),
            Arguments.of("UNLOCK", "LOCK", true),
            Arguments.of("UNBIND", "BIND", true),
            Arguments.of("PROPPATCH", "PROPPATCH", false),
            Arguments.of("PROPPATCH", "ORDERPATCH", true),
            Arguments.of("PROPFIND", "PROPFIND", false),
            // Try some non-standard method declarations
            Arguments.of("CorpQuery", "CorpQuery", false),
            Arguments.of("CorpQuery", "GET", true),
            Arguments.of("CorpQuery", "POST", true)
        );
    }

    /**
     * Tests a forbidden constraint with an http-method-omission.
     */
    @ParameterizedTest
    @MethodSource("singleMethodOmissionCases")
    public void testSingleForbiddenMethodOmissionConstraint(String httpMethodOmission, String requestHttpMethod, boolean constraintApplies) throws Exception
    {
        _security.setConstraintMappings(Collections.singletonList(newOmissionMapping("/test/*", newForbidConstraint(), httpMethodOmission)));
        _server.start();

        String message = "omit " + httpMethodOmission + ", request " + requestHttpMethod;
        RoleInfo roleInfo = _security.prepareConstraintInfo("/test/foo", requestHttpMethod);
        assertThat(message + " roleInfo isChecked", roleInfo.isChecked(), is(constraintApplies));
        assertThat(message + " forbidden", roleInfo.isForbidden(), is(constraintApplies));
    }

    /**
     * Tests a constraint requiring a role with two http-method-omissions.
     */
    @ParameterizedTest
    @MethodSource("singleMethodOmissionCases")
    public void testRoleMethodOmissionsConstraint(String httpMethodOmission, String requestHttpMethod, boolean constraintApplies) throws Exception
    {
        Constraint adminConstraint = new Constraint();
        adminConstraint.setAuthenticate(true);
        adminConstraint.setRoles(new String[]{"admin"});
        _security.setConstraintMappings(
            Collections.singletonList(newOmissionMapping("/test/*", adminConstraint, "HEAD", httpMethodOmission)),
            Collections.singleton("admin"));
        _server.start();

        String message = "omit HEAD and " + httpMethodOmission + ", request " + requestHttpMethod;
        RoleInfo roleInfo = _security.prepareConstraintInfo("/test/foo", requestHttpMethod);
        assertThat(message + " roleInfo isChecked", roleInfo.isChecked(), is(constraintApplies));
        if (constraintApplies)
            assertThat(message + " roles", roleInfo.getRoles(), contains("admin"));
    }

    /**
     * Tests an allowed constraint with an http-method-omission.
     */
    @ParameterizedTest
    @MethodSource("singleMethodOmissionCases")
    public void testSingleAllowedMethodOmissionConstraint(String httpMethodOmission, String requestHttpMethod, boolean constraintApplies) throws Exception
    {
        _security.setConstraintMappings(Collections.singletonList(newOmissionMapping("/test/*", newAllowConstraint(), httpMethodOmission)));
        _server.start();

        String message = "omit " + httpMethodOmission + ", request " + requestHttpMethod;
        RoleInfo roleInfo = _security.prepareConstraintInfo("/test/foo", requestHttpMethod);
        // An allowed constraint is never checked nor forbidden, whether it applies or not.
        assertThat(message + " roleInfo isChecked", roleInfo.isChecked(), is(false));
        assertThat(message + " forbidden", roleInfo.isForbidden(), is(false));
    }

    public static Stream<Arguments> combinedMethodOmissionConstraintsCases()
    {
        return Stream.of(
            // Neither constraint covers GET
            Arguments.of("GET", false),
            // The forbidden constraint wins
            Arguments.of("PUT", true),
            Arguments.of("POST", true),
            Arguments.of("DELETE", true)
        );
    }

    /**
     * Two constraints with the same path and the same http-method-omission, one allowed and then one forbidden.
     */
    @ParameterizedTest
    @MethodSource("combinedMethodOmissionConstraintsCases")
    public void testCombinedAllowedForbiddenMethodOmissionConstraints(String httpMethod, boolean expectedForbidden) throws Exception
    {
        _security.setConstraintMappings(Arrays.asList(
            newOmissionMapping("/test/*", newAllowConstraint(), "GET"),
            newOmissionMapping("/test/*", newForbidConstraint(), "GET")));
        _server.start();

        RoleInfo roleInfo = _security.prepareConstraintInfo("/test/foo", httpMethod);
        assertThat(httpMethod + " roleInfo isChecked", roleInfo.isChecked(), is(expectedForbidden));
        assertThat(httpMethod + " forbidden", roleInfo.isForbidden(), is(expectedForbidden));
    }

    /**
     * Two constraints with the same path and the same http-method-omission, one forbidden and then one allowed.
     */
    @ParameterizedTest
    @MethodSource("combinedMethodOmissionConstraintsCases")
    public void testCombinedForbiddenAllowedMethodOmissionConstraints(String httpMethod, boolean expectedForbidden) throws Exception
    {
        _security.setConstraintMappings(Arrays.asList(
            newOmissionMapping("/test/*", newForbidConstraint(), "GET"),
            newOmissionMapping("/test/*", newAllowConstraint(), "GET")));
        _server.start();

        RoleInfo roleInfo = _security.prepareConstraintInfo("/test/foo", httpMethod);
        assertThat(httpMethod + " roleInfo isChecked", roleInfo.isChecked(), is(expectedForbidden));
        assertThat(httpMethod + " forbidden", roleInfo.isForbidden(), is(expectedForbidden));
    }

    private static Constraint newAdminConstraint()
    {
        Constraint constraint = new Constraint();
        constraint.setAuthenticate(true);
        constraint.setRoles(new String[]{"admin"});
        constraint.setName("admin");
        return constraint;
    }

    public static Stream<Arguments> forbiddenOmissionWithOtherConstraintCases()
    {
        return Stream.of(
            // Another constraint with different omissions; DELETE is covered by both.
            Arguments.of(Arrays.asList(
                newOmissionMapping("/test/*", newForbidConstraint(), "GET"),
                newOmissionMapping("/test/*", newAdminConstraint(), "POST")), "DELETE"),
            Arguments.of(Arrays.asList(
                newOmissionMapping("/test/*", newAdminConstraint(), "POST"),
                newOmissionMapping("/test/*", newForbidConstraint(), "GET")), "DELETE"),
            // Another constraint for all methods; POST is covered by both.
            Arguments.of(Arrays.asList(
                newOmissionMapping("/test/*", newForbidConstraint(), "GET"),
                newMapping("/test/*", newAdminConstraint())), "POST"),
            Arguments.of(Arrays.asList(
                newMapping("/test/*", newAdminConstraint()),
                newOmissionMapping("/test/*", newForbidConstraint(), "GET")), "POST"),
            // The same forbidden omissions twice, then another constraint.
            Arguments.of(Arrays.asList(
                newOmissionMapping("/test/*", newForbidConstraint(), "GET"),
                newOmissionMapping("/test/*", newForbidConstraint(), "GET"),
                newOmissionMapping("/test/*", newAdminConstraint(), "POST")), "DELETE"),
            // An allowed constraint made forbidden by one with the same omissions, then another constraint.
            Arguments.of(Arrays.asList(
                newOmissionMapping("/test/*", newAllowConstraint(), "GET"),
                newOmissionMapping("/test/*", newForbidConstraint(), "GET"),
                newOmissionMapping("/test/*", newAdminConstraint(), "POST")), "DELETE")
        );
    }

    /**
     * A forbidden constraint with an http-method-omission, combined with another constraint
     * that also applies to the request, is forbidden (and does not fail).
     */
    @ParameterizedTest
    @MethodSource("forbiddenOmissionWithOtherConstraintCases")
    public void testForbiddenMethodOmissionWithOtherConstraint(List<ConstraintMapping> mappings, String httpMethod) throws Exception
    {
        _security.setConstraintMappings(mappings, Collections.singleton("admin"));
        _server.start();

        RoleInfo roleInfo = _security.prepareConstraintInfo("/test/foo", httpMethod);
        assertThat(httpMethod + " forbidden", roleInfo.isForbidden(), is(true));
        // GET is omitted by the forbidden constraint, so it is not forbidden.
        roleInfo = _security.prepareConstraintInfo("/test/foo", "GET");
        assertThat("GET forbidden", roleInfo.isForbidden(), is(false));
    }

    /**
     * A constraint added when started is combined with a previous constraint with the same http-method-omission.
     */
    @Test
    public void testAddConstraintMappingWhenStartedIsCombined() throws Exception
    {
        _security.setConstraintMappings(Collections.singletonList(newOmissionMapping("/test/*", newForbidConstraint(), "GET")));
        _server.start();

        _security.addConstraintMapping(newOmissionMapping("/test/*", newAllowConstraint(), "GET"));

        RoleInfo roleInfo = _security.prepareConstraintInfo("/test/foo", "POST");
        assertThat(roleInfo.isForbidden(), is(true));
        roleInfo = _security.prepareConstraintInfo("/test/foo", "GET");
        assertThat(roleInfo.isForbidden(), is(false));
    }

    /**
     * Setting the constraints when started gives the same result as starting with those constraints.
     */
    @Test
    public void testSetConstraintMappingsWhenStartedReplacesMappings() throws Exception
    {
        _security.setConstraintMappings(Arrays.asList(
            newOmissionMapping("/test/*", newForbidConstraint(), "GET"),
            newMapping("/old/*", newForbidConstraint())));
        _server.start();
        assertThat(_security.prepareConstraintInfo("/test/foo", "POST").isForbidden(), is(true));
        assertThat(_security.prepareConstraintInfo("/old/foo", "GET").isForbidden(), is(true));

        List<ConstraintMapping> mappings = Arrays.asList(
            newOmissionMapping("/test/*", newAllowConstraint(), "GET"),
            newMapping("/new/*", newForbidConstraint()));
        _security.setConstraintMappings(mappings);

        Server coldServer = new Server();
        ConstraintSecurityHandler cold = newSecurityHandler(coldServer);
        cold.setConstraintMappings(mappings);
        coldServer.start();
        try
        {
            for (String path : Arrays.asList("/test/foo", "/old/foo", "/new/foo"))
            {
                for (String method : Arrays.asList("GET", "POST"))
                {
                    RoleInfo expected = cold.prepareConstraintInfo(path, method);
                    RoleInfo actual = _security.prepareConstraintInfo(path, method);
                    String message = method + " " + path;
                    if (expected == null)
                    {
                        assertThat(message, actual, is(nullValue()));
                    }
                    else
                    {
                        assertThat(message + " isChecked", actual.isChecked(), is(expected.isChecked()));
                        assertThat(message + " isForbidden", actual.isForbidden(), is(expected.isForbidden()));
                    }
                }
            }
        }
        finally
        {
            coldServer.stop();
        }

        // The constraints that were replaced do not apply anymore.
        assertThat(_security.prepareConstraintInfo("/old/foo", "GET"), is(nullValue()));
        assertThat(_security.prepareConstraintInfo("/test/foo", "POST").isForbidden(), is(false));
        assertThat(_security.prepareConstraintInfo("/new/foo", "GET").isForbidden(), is(true));
    }

    /**
     * A ConstraintSecurityHandler that, once armed, pauses the next rebuild of the
     * constraints right after processing the mapping for the given path spec.
     */
    private static class PausingSecurityHandler extends ConstraintSecurityHandler
    {
        private final String _pausePathSpec;
        private final CountDownLatch _paused = new CountDownLatch(1);
        private final CountDownLatch _resume = new CountDownLatch(1);
        private volatile boolean _armed;

        private PausingSecurityHandler(String pausePathSpec)
        {
            _pausePathSpec = pausePathSpec;
        }

        @Override
        protected void processConstraintMapping(ConstraintMapping mapping)
        {
            super.processConstraintMapping(mapping);
            if (_armed && _pausePathSpec.equals(mapping.getPathSpec()))
            {
                _armed = false;
                _paused.countDown();
                try
                {
                    _resume.await(10, TimeUnit.SECONDS);
                }
                catch (InterruptedException e)
                {
                    throw new RuntimeException(e);
                }
            }
        }
    }

    private static Thread startThread(Runnable runnable, AtomicReference<Throwable> failure)
    {
        Thread thread = new Thread(() ->
        {
            try
            {
                runnable.run();
            }
            catch (Throwable x)
            {
                failure.compareAndSet(null, x);
            }
        });
        thread.start();
        return thread;
    }

    private PausingSecurityHandler startPausingSecurityHandler(List<ConstraintMapping> mappings) throws Exception
    {
        ContextHandler contextHandler = new ContextHandler("/ctx");
        _server.setHandler(contextHandler);
        PausingSecurityHandler security = new PausingSecurityHandler("/any/*");
        contextHandler.setHandler(security);
        security.setConstraintMappings(mappings, Collections.singleton("admin"));
        _server.start();
        return security;
    }

    private static Constraint newAnyRoleConstraint()
    {
        Constraint constraint = new Constraint();
        constraint.setAuthenticate(true);
        constraint.setRoles(new String[]{Constraint.ANY_ROLE});
        constraint.setName("anyRole");
        return constraint;
    }

    /**
     * A role added while the constraints are being rebuilt is not lost.
     */
    @Test
    public void testAddRoleWhileRebuildingMappings() throws Exception
    {
        List<ConstraintMapping> mappings = Collections.singletonList(newMapping("/any/*", newAnyRoleConstraint()));
        PausingSecurityHandler security = startPausingSecurityHandler(mappings);

        AtomicReference<Throwable> failure = new AtomicReference<>();
        security._armed = true;
        Thread rebuild = startThread(() -> security.setConstraintMappings(mappings, Collections.singleton("admin")), failure);
        assertTrue(security._paused.await(10, TimeUnit.SECONDS));

        Thread addRole = startThread(() -> security.addRole("late"), failure);
        addRole.join(500);
        security._resume.countDown();
        rebuild.join(10000);
        addRole.join(10000);
        assertThat(failure.get(), is(nullValue()));

        assertThat(security.prepareConstraintInfo("/any/foo", "GET").getRoles(), containsInAnyOrder("admin", "late"));
    }

    /**
     * A constraint added while the constraints are being rebuilt waits for the rebuild
     * to complete, and is then applied.
     */
    @Test
    public void testAddConstraintMappingWhileRebuildingMappings() throws Exception
    {
        List<ConstraintMapping> mappings = Collections.singletonList(newMapping("/any/*", newAnyRoleConstraint()));
        PausingSecurityHandler security = startPausingSecurityHandler(mappings);

        AtomicReference<Throwable> failure = new AtomicReference<>();
        security._armed = true;
        Thread rebuild = startThread(() -> security.setConstraintMappings(mappings, Collections.singleton("admin")), failure);
        assertTrue(security._paused.await(10, TimeUnit.SECONDS));

        Thread add = startThread(() -> security.addConstraintMapping(newMapping("/late/*", newForbidConstraint())), failure);
        add.join(500);
        assertTrue(add.isAlive(), "addConstraintMapping() must wait for the rebuild to complete");
        security._resume.countDown();
        rebuild.join(10000);
        add.join(10000);
        assertThat(failure.get(), is(nullValue()));

        assertThat(security.prepareConstraintInfo("/late/foo", "GET").isForbidden(), is(true));
        assertThat(security.prepareConstraintInfo("/any/foo", "GET").isChecked(), is(true));
    }
}
