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

package org.eclipse.jetty.client.util;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;

import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.api.Authentication;

public abstract class AbstractAuthentication implements Authentication
{
    private final URI uri;
    private final String realm;

    public AbstractAuthentication(URI uri, String realm)
    {
        this.uri = uri;
        this.realm = realm;
    }

    public abstract String getType();

    public URI getURI()
    {
        return uri;
    }

    public String getRealm()
    {
        return realm;
    }

    @Override
    public boolean matches(String type, URI uri, String realm)
    {
        if (!getType().equalsIgnoreCase(type))
            return false;

        if (!this.realm.equals(ANY_REALM) && !this.realm.equals(realm))
            return false;

        return matchesURI(this.uri, uri);
    }

    /**
     * <p>Returns whether the second URI is within the scope of the first URI.</p>
     * <p>The schemes, the hosts and the ports must match, and the path of the
     * second URI must be equal to the path of the first URI, or below it.</p>
     * <p>The paths are compared in canonical form, that is without path parameters,
     * with normalized percent-encoding and without dot segments, and they are
     * compared at segment boundaries: {@code /ctx} matches {@code /ctx/path},
     * but neither {@code /ctx2} nor {@code /ctx/../path}.</p>
     *
     * @param uri1 the URI that defines the scope
     * @param uri2 the URI to test
     * @return whether the second URI is within the scope of the first URI
     */
    public static boolean matchesURI(URI uri1, URI uri2)
    {
        String scheme = uri1.getScheme();
        if (scheme == null || !scheme.equalsIgnoreCase(uri2.getScheme()))
            return false;

        String host = uri1.getHost();
        if (host == null || !host.equalsIgnoreCase(uri2.getHost()))
            return false;

        // Handle default HTTP ports.
        if (HttpClient.normalizePort(scheme, uri1.getPort()) != HttpClient.normalizePort(scheme, uri2.getPort()))
            return false;

        // Compare canonical paths.
        String path1 = canonicalPath(uri1.getRawPath());
        String path2 = canonicalPath(uri2.getRawPath());
        if (path1 == null || path2 == null)
            return false;

        if (path1.endsWith("/"))
            path1 = path1.substring(0, path1.length() - 1);

        if (path1.isEmpty())
            return true;

        if (!path2.startsWith(path1))
            return false;

        if (path2.length() == path1.length())
            return true;

        // Must match at a segment boundary.
        return path2.charAt(path1.length()) == '/';
    }

    /**
     * <p>Converts an encoded URI path to a canonical form that can be compared as a string:</p>
     * <ul>
     * <li>path parameters are removed;</li>
     * <li>percent-encoded unreserved characters are decoded, and the other
     * percent-encoded characters are kept encoded with upper case hex digits;</li>
     * <li>dot segments are resolved.</li>
     * </ul>
     *
     * @param rawPath the encoded URI path
     * @return the canonical path, or null if the path is not valid or it navigates above the root
     */
    private static String canonicalPath(String rawPath)
    {
        if (rawPath == null)
            return null;

        int length = rawPath.length();
        StringBuilder builder = new StringBuilder(length);
        boolean parameter = false;
        for (int i = 0; i < length; ++i)
        {
            char c = rawPath.charAt(i);
            if (c == '/')
            {
                parameter = false;
                builder.append(c);
            }
            else if (parameter)
            {
                // Skip the path parameters of the segment.
                continue;
            }
            else if (c == ';')
            {
                parameter = true;
            }
            else if (c == '%')
            {
                if (i + 2 >= length)
                    return null;
                int hi = Character.digit(rawPath.charAt(i + 1), 16);
                int lo = Character.digit(rawPath.charAt(i + 2), 16);
                if (hi < 0 || lo < 0)
                    return null;
                i += 2;
                char decoded = (char)((hi << 4) + lo);
                if (isUnreserved(decoded))
                    builder.append(decoded);
                else
                    builder.append('%').append(Character.toUpperCase(Character.forDigit(hi, 16))).append(Character.toUpperCase(Character.forDigit(lo, 16)));
            }
            else
            {
                builder.append(c);
            }
        }

        // Resolve the dot segments.
        String[] segments = builder.toString().split("/", -1);
        List<String> canonical = new ArrayList<>(segments.length);
        for (int i = 0; i < segments.length; ++i)
        {
            String segment = segments[i];
            boolean last = i == segments.length - 1;
            if (".".equals(segment))
            {
                if (last)
                    canonical.add("");
            }
            else if ("..".equals(segment))
            {
                // The first element is the empty string before the leading slash.
                if (canonical.size() <= 1)
                    return null;
                canonical.remove(canonical.size() - 1);
                if (last)
                    canonical.add("");
            }
            else
            {
                canonical.add(segment);
            }
        }
        return String.join("/", canonical);
    }

    private static boolean isUnreserved(char c)
    {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '.' || c == '_' || c == '~';
    }
}
