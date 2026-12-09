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

package org.eclipse.jetty.security.authentication;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.security.Principal;
import java.util.LinkedHashSet;
import java.util.Set;
import javax.security.auth.Subject;
import javax.servlet.http.HttpSession;
import javax.servlet.http.HttpSessionActivationListener;
import javax.servlet.http.HttpSessionBindingEvent;
import javax.servlet.http.HttpSessionBindingListener;
import javax.servlet.http.HttpSessionEvent;

import org.eclipse.jetty.security.AbstractLoginService;
import org.eclipse.jetty.security.AbstractUserAuthentication;
import org.eclipse.jetty.security.Authenticator;
import org.eclipse.jetty.security.ConstraintAware;
import org.eclipse.jetty.security.DefaultUserIdentity;
import org.eclipse.jetty.security.IdentityService;
import org.eclipse.jetty.security.LoginService;
import org.eclipse.jetty.security.NamePrincipal;
import org.eclipse.jetty.security.SecurityHandler;
import org.eclipse.jetty.server.UserIdentity;
import org.eclipse.jetty.util.log.Log;
import org.eclipse.jetty.util.log.Logger;

/**
 * SessionAuthentication
 *
 * When a user has been successfully authenticated with some types
 * of Authenticator, the Authenticator stashes a SessionAuthentication
 * into an HttpSession to remember that the user is authenticated.
 */
public class SessionAuthentication extends AbstractUserAuthentication
    implements Serializable, HttpSessionActivationListener, HttpSessionBindingListener
{
    private static final Logger LOG = Log.getLogger(SessionAuthentication.class);

    private static final long serialVersionUID = -4643200685888258706L;

    public static final String __J_AUTHENTICATED = "org.eclipse.jetty.security.UserIdentity";

    private final String _name;
    private final Object _credentials;
    // Not final, so that it can be set when an authentication in the legacy format is restored.
    private String[] _roles;
    private transient HttpSession _session;
    private transient boolean _persistAuthenticationCredentials;

    public SessionAuthentication(String method, UserIdentity userIdentity, Object credentials)
    {
        this(method, userIdentity, credentials, false);
    }

    public SessionAuthentication(String method, UserIdentity userIdentity, Object credentials, boolean persistAuthenticationCredentials)
    {
        super(method, userIdentity);
        _name = userIdentity.getUserPrincipal().getName();
        _credentials = credentials;
        _roles = getRoles(userIdentity);
        _persistAuthenticationCredentials = persistAuthenticationCredentials;
    }

    /**
     * Gets the names of the roles of the given user, so that the user can be given the
     * same roles when this authentication is restored without logging in again.
     *
     * @param userIdentity the identity of the user
     * @return the names of the roles of the user
     */
    private static String[] getRoles(UserIdentity userIdentity)
    {
        if (userIdentity instanceof DefaultUserIdentity)
        {
            String[] roles = ((DefaultUserIdentity)userIdentity).getRoles();
            if (roles != null)
                return roles;
        }

        Set<String> roles = new LinkedHashSet<>();

        // Extract the names of the role principals from the Subject.
        Subject subject = userIdentity.getSubject();
        if (subject != null)
        {
            for (Principal principal : subject.getPrincipals())
            {
                if (principal instanceof AbstractLoginService.RolePrincipal && userIdentity.isUserInRole(principal.getName(), null))
                    roles.add(principal.getName());
            }
        }

        // Verify the roles known by the SecurityHandler.
        SecurityHandler security = SecurityHandler.getCurrentSecurityHandler();
        if (security instanceof ConstraintAware)
        {
            Set<String> knownRoles = ((ConstraintAware)security).getRoles();
            if (knownRoles != null)
            {
                for (String role : knownRoles)
                {
                    if (userIdentity.isUserInRole(role, null))
                        roles.add(role);
                }
            }
        }

        return roles.toArray(new String[0]);
    }

    @Override
    public UserIdentity getUserIdentity()
    {
        if (_userIdentity == null)
            throw new IllegalStateException("!UserIdentity");
        return super.getUserIdentity();
    }

    private void readObject(ObjectInputStream stream)
        throws IOException, ClassNotFoundException
    {
        stream.defaultReadObject();

        SecurityHandler security = SecurityHandler.getCurrentSecurityHandler();
        if (security == null)
        {
            if (LOG.isDebugEnabled())
                LOG.debug("!SecurityHandler");
            return;
        }

        LoginService loginService;
        Authenticator authenticator = security.getAuthenticator();
        if (authenticator instanceof LoginAuthenticator)
        {
            loginService = ((LoginAuthenticator)authenticator).getLoginService();
            _persistAuthenticationCredentials = ((LoginAuthenticator)authenticator).isPersistAuthenticationCredentials();
        }
        else
        {
            loginService = security.getLoginService();
            _persistAuthenticationCredentials = security.isPersistAuthenticationCredentials();
        }

        // If the credentials are persisted, always login again with the LoginService.
        // If there are no roles, this authentication was serialized by a version that
        // always persisted the credentials, so login again with the LoginService.
        if (_persistAuthenticationCredentials || _roles == null)
        {
            if (loginService == null)
            {
                if (LOG.isDebugEnabled())
                    LOG.debug("!LoginService");
                return;
            }

            _userIdentity = loginService.login(_name, _credentials, null);
            // An authentication in the legacy format has no roles: record them, so that if it is
            // serialized again without the credentials, it can still be restored without login.
            if (_roles == null && _userIdentity != null)
                _roles = getRoles(_userIdentity);
            if (LOG.isDebugEnabled())
                LOG.debug("Deserialized and relogged in {}", this);
        }
        else
        {
            IdentityService identityService = loginService == null ? security.getIdentityService() : loginService.getIdentityService();
            if (identityService == null)
            {
                if (LOG.isDebugEnabled())
                    LOG.debug("!IdentityService");
                return;
            }

            // The credentials were not persisted: restore the
            // user with the name and the roles that it had.
            Subject subject = new Subject();
            NamePrincipal principal = new NamePrincipal(_name);
            subject.getPrincipals().add(principal);
            for (String role : _roles)
            {
                if (role != null)
                    subject.getPrincipals().add(new AbstractLoginService.RolePrincipal(role));
            }
            subject.setReadOnly();

            _userIdentity = identityService.newUserIdentity(subject, principal, _roles);
            if (LOG.isDebugEnabled())
                LOG.debug("Deserialized {}", this);
        }
    }

    private void writeObject(ObjectOutputStream stream) throws IOException
    {
        ObjectOutputStream.PutField fields = stream.putFields();
        fields.put("_name", _name);
        // Do not write the credentials (for example, a clear text password) unless configured to do so.
        fields.put("_credentials", _persistAuthenticationCredentials ? _credentials : null);
        fields.put("_roles", _roles);
        stream.writeFields();
    }

    @Override
    @Deprecated
    public void logout()
    {
    }

    @Override
    public String toString()
    {
        return String.format("%s@%x{%s,%s}", this.getClass().getSimpleName(), hashCode(), _session == null ? "-" : _session.getId(), _userIdentity);
    }

    @Override
    public void sessionWillPassivate(HttpSessionEvent se)
    {
    }

    @Override
    public void sessionDidActivate(HttpSessionEvent se)
    {
        if (_session == null)
        {
            _session = se.getSession();
        }
    }

    @Override
    @Deprecated
    public void valueBound(HttpSessionBindingEvent event)
    {
    }

    @Override
    @Deprecated
    public void valueUnbound(HttpSessionBindingEvent event)
    {
    }
}
