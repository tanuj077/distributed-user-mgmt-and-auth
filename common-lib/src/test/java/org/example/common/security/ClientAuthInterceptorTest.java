package org.example.common.security;

import com.google.protobuf.StringValue;
import io.grpc.*;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public class ClientAuthInterceptorTest {

    @Test
    void testAuthorizationHeaderIsAdded() {
        String fakeToken = "fake-jwt-token";
        ClientAuthInterceptor interceptor = new ClientAuthInterceptor(fakeToken);

        // Fake channel to capture headers
        Channel fakeChannel = new Channel() {
            @Override
            public String authority() {
                return "fake-authority";
            }

            @Override
            public <ReqT, RespT> ClientCall<ReqT, RespT> newCall(
                    MethodDescriptor<ReqT, RespT> methodDescriptor, CallOptions callOptions) {
                return new ClientCall<>() {
                    @Override
                    public void start(Listener<RespT> listener, Metadata headers) {
                        Metadata.Key<String> key =
                                Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
                        assertEquals("Bearer " + fakeToken, headers.get(key));
                    }

                    @Override public void request(int numMessages) {}
                    @Override public void cancel(String message, Throwable cause) {}
                    @Override public void halfClose() {}
                    @Override public void sendMessage(ReqT message) {}
                };
            }
        };

        MethodDescriptor<StringValue, StringValue> methodDescriptor =
                MethodDescriptor.<StringValue, StringValue>newBuilder()
                        .setType(MethodDescriptor.MethodType.UNARY)
                        .setFullMethodName("fake/FakeMethod")
                        .setRequestMarshaller(io.grpc.protobuf.ProtoUtils.marshaller(
                                StringValue.getDefaultInstance()))
                        .setResponseMarshaller(io.grpc.protobuf.ProtoUtils.marshaller(
                                StringValue.getDefaultInstance()))
                        .build();

        interceptor.interceptCall(
                methodDescriptor,
                CallOptions.DEFAULT,
                fakeChannel
        ).start(new ClientCall.Listener<>() {}, new Metadata());
    }
}
