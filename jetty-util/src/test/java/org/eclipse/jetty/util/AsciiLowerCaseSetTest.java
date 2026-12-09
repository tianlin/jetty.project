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

package org.eclipse.jetty.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class AsciiLowerCaseSetTest
{
    @Test
    public void testCaseInsensitive()
    {
        AsciiLowerCaseSet set = new AsciiLowerCaseSet();
        assertTrue(set.add("LocalHost:8080"));
        assertFalse(set.add("LOCALHOST:8080"));
        assertTrue(set.contains("localhost:8080"));
        assertTrue(set.contains("LOCALHOST:8080"));

        assertTrue(set.remove("LOCALHOST:8080"));
        assertFalse(set.contains("localhost:8080"));
        assertTrue(set.isEmpty());
        assertFalse(set.remove("localhost:8080"));
    }
}
