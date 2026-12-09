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

package org.eclipse.jetty.http2;

import java.io.IOException;
import java.nio.channels.ClosedChannelException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import org.eclipse.jetty.http2.api.Session;
import org.eclipse.jetty.http2.frames.GoAwayFrame;
import org.eclipse.jetty.http2.frames.HeadersFrame;
import org.eclipse.jetty.http2.frames.PingFrame;
import org.eclipse.jetty.http2.frames.PushPromiseFrame;
import org.eclipse.jetty.http2.generator.Generator;
import org.eclipse.jetty.io.ByteArrayEndPoint;
import org.eclipse.jetty.io.ByteBufferPool;
import org.eclipse.jetty.io.MappedByteBufferPool;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.FutureCallback;
import org.junit.jupiter.api.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.instanceOf;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * CVE-2026-12611: once the flusher has been terminated it must stay terminated,
 * otherwise entries appended afterwards are queued in a flusher that will never
 * process them, and the threads waiting for their completion block forever.
 */
public class HTTP2FlusherTerminateTest
{
    private static HTTP2Session newSession(ByteArrayEndPoint endPoint)
    {
        Generator generator = new Generator(new MappedByteBufferPool());
        return new HTTP2Session(null, endPoint, null, generator, new Session.Listener.Adapter(), new SimpleFlowControlStrategy(), 2)
        {
            @Override
            public void onHeaders(HeadersFrame frame)
            {
            }

            @Override
            public void onPushPromise(PushPromiseFrame frame)
            {
            }
        };
    }

    @Test
    public void testTerminateWithoutCauseDoesNotClearPreviousFailure()
    {
        HTTP2Flusher flusher = new HTTP2Flusher(newSession(new ByteArrayEndPoint()));

        // The flusher fails, for example because a write failed.
        IOException failure = new IOException("write_failure");
        flusher.terminate(failure);

        // The session is then terminated by the GOAWAY handling,
        // which has not recorded any failure for the session.
        flusher.terminate(null);

        // Entries appended from now on must be failed immediately rather than queued.
        FutureCallback callback = new FutureCallback();
        boolean queued = flusher.append(new TestEntry(callback));

        assertFalse(queued);
        ExecutionException x = assertThrows(ExecutionException.class, () -> callback.get(5, TimeUnit.SECONDS));
        assertSame(failure, x.getCause());
    }

    @Test
    public void testSecondFailureDoesNotReplaceFirstFailure()
    {
        HTTP2Flusher flusher = new HTTP2Flusher(newSession(new ByteArrayEndPoint()));

        IOException failure = new IOException("first");
        flusher.terminate(failure);
        flusher.terminate(new IOException("second"));

        FutureCallback callback = new FutureCallback();
        assertFalse(flusher.append(new TestEntry(callback)));
        ExecutionException x = assertThrows(ExecutionException.class, () -> callback.get(5, TimeUnit.SECONDS));
        assertSame(failure, x.getCause());
    }

    @Test
    public void testSessionTerminatedByGoAwayTerminatesFlusher()
    {
        ByteArrayEndPoint endPoint = new ByteArrayEndPoint();
        endPoint.setGrowOutput(true);
        HTTP2Session session = newSession(endPoint);

        // A GOAWAY is received when there are no streams: the session
        // replies with a GOAWAY and terminates, with no failure recorded.
        session.onGoAway(new GoAwayFrame(0, ErrorCode.NO_ERROR.code, null));

        FutureCallback callback = new FutureCallback();
        session.ping(new PingFrame(false), callback);

        ExecutionException x = assertThrows(ExecutionException.class, () -> callback.get(5, TimeUnit.SECONDS));
        assertThat(x.getCause(), instanceOf(ClosedChannelException.class));
    }

    private static class TestEntry extends HTTP2Flusher.Entry
    {
        private TestEntry(Callback callback)
        {
            super(new PingFrame(false), null, callback);
        }

        @Override
        public int getFrameBytesGenerated()
        {
            return 0;
        }

        @Override
        protected boolean generate(ByteBufferPool.Lease lease)
        {
            return true;
        }

        @Override
        public long onFlushed(long bytes)
        {
            return 0;
        }
    }
}
