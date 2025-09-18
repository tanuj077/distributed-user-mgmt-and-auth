package org.example.common.security;

import io.grpc.*;

public class ClientAuthInterceptor implements ClientInterceptor {

    private final String jwtToken;

    public ClientAuthInterceptor(String jwtToken) {
        this.jwtToken = jwtToken;
    }


    @Override
    public <ReqT, RespT> ClientCall<ReqT, RespT> interceptCall(
            MethodDescriptor<ReqT, RespT> method,
            CallOptions callOptions,
            Channel next) {

        return new ForwardingClientCall.SimpleForwardingClientCall<>(next.newCall(method, callOptions)) {
            @Override
            public void start(Listener<RespT> responseListener, Metadata headers) {
                if (jwtToken != null && !jwtToken.isEmpty()) {
                    Metadata.Key<String> AUTHORIZATION_METADATA_KEY =
                            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
                    headers.put(AUTHORIZATION_METADATA_KEY, "Bearer " + jwtToken);
                }
                super.start(responseListener, headers);
            }
        };
    }
}
