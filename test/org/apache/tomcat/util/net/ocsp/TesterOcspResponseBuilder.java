/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.ocsp;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Builds DER encoded OCSP responses at runtime, in answer to the OCSP request actually sent by the server, so that
 * tests control every property of the response that the OCSP client has to validate: the certificate status, the
 * signature, the responder, the validity period, the nonce and the certificate the response is for.
 * <p>
 * The response is signed with the provided key and the provided certificate is embedded in the response and used as
 * the responder ID (by name).
 */
public class TesterOcspResponseBuilder {

    public enum CertStatus {
        GOOD,
        REVOKED
    }

    public enum NonceMode {
        /** Copy the nonce from the request to the response */
        ECHO,
        /** Do not include a nonce in the response */
        NONE,
        /** Include a nonce in the response that does not match the one in the request */
        MISMATCH
    }

    private static final DateTimeFormatter GENERALIZED_TIME =
            DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC);

    // id-pkix-ocsp-basic 1.3.6.1.5.5.7.48.1.1
    private static final byte[] OID_OCSP_BASIC =
            { 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };
    // id-pkix-ocsp-nonce 1.3.6.1.5.5.7.48.1.2
    private static final byte[] OID_OCSP_NONCE =
            { 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02 };
    // sha256WithRSAEncryption 1.2.840.113549.1.1.11 with NULL parameters
    private static final byte[] ALG_SHA256_WITH_RSA = { 0x30, 0x0D, 0x06, 0x09, 0x2A, (byte) 0x86, 0x48,
            (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00 };
    // OCSPResponseStatus successful(0)
    private static final byte[] RESPONSE_STATUS_SUCCESSFUL = { 0x0A, 0x01, 0x00 };
    // CertStatus good [0] IMPLICIT NULL
    private static final byte[] CERT_STATUS_GOOD = { (byte) 0x80, 0x00 };
    // CRLReason keyCompromise(1)
    private static final byte[] CRL_REASON_KEY_COMPROMISE = { 0x0A, 0x01, 0x01 };

    private static final int TAG_SEQUENCE = 0x30;
    private static final int TAG_OCTET_STRING = 0x04;
    private static final int TAG_BIT_STRING = 0x03;
    private static final int TAG_GENERALIZED_TIME = 0x18;
    private static final int TAG_CONTEXT_0 = 0xA0;
    private static final int TAG_CONTEXT_1 = 0xA1;
    private static final int TAG_CONTEXT_2 = 0xA2;

    private final X509Certificate signerCertificate;
    private final PrivateKey signerKey;

    private CertStatus certStatus = CertStatus.GOOD;
    private NonceMode nonceMode = NonceMode.ECHO;
    // Offsets, in seconds, from the time the response is built
    private long thisUpdateOffset = -60;
    private long nextUpdateOffset = 24 * 60 * 60;
    private boolean invalidSignature = false;
    private boolean otherCertificate = false;
    private boolean noBasicResponse = false;

    private volatile int requestCount = 0;
    private volatile boolean lastRequestHadNonce = false;


    public TesterOcspResponseBuilder(X509Certificate signerCertificate, PrivateKey signerKey) {
        this.signerCertificate = signerCertificate;
        this.signerKey = signerKey;
    }


    public TesterOcspResponseBuilder setCertStatus(CertStatus certStatus) {
        this.certStatus = certStatus;
        return this;
    }


    public TesterOcspResponseBuilder setNonceMode(NonceMode nonceMode) {
        this.nonceMode = nonceMode;
        return this;
    }


    /**
     * Set the validity period of the response, relative to the time the response is built.
     *
     * @param thisUpdateOffset Offset in seconds of thisUpdate
     * @param nextUpdateOffset Offset in seconds of nextUpdate
     *
     * @return this builder
     */
    public TesterOcspResponseBuilder setValidity(long thisUpdateOffset, long nextUpdateOffset) {
        this.thisUpdateOffset = thisUpdateOffset;
        this.nextUpdateOffset = nextUpdateOffset;
        return this;
    }


    /**
     * Corrupt the signature of the response so it no longer matches the signed data.
     *
     * @return this builder
     */
    public TesterOcspResponseBuilder setInvalidSignature() {
        this.invalidSignature = true;
        return this;
    }


    /**
     * Answer for a different certificate (different serial number) than the one in the request.
     *
     * @return this builder
     */
    public TesterOcspResponseBuilder setOtherCertificate() {
        this.otherCertificate = true;
        return this;
    }


    /**
     * Return a successful response that does not contain any response bytes (i.e. no basic response).
     *
     * @return this builder
     */
    public TesterOcspResponseBuilder setNoBasicResponse() {
        this.noBasicResponse = true;
        return this;
    }


    public int getRequestCount() {
        return requestCount;
    }


    public boolean getLastRequestHadNonce() {
        return lastRequestHadNonce;
    }


    /**
     * Build the DER encoded OCSPResponse for the given DER encoded OCSPRequest.
     *
     * @param request The OCSP request received by the responder
     *
     * @return the DER encoded OCSP response
     *
     * @throws GeneralSecurityException if the response cannot be signed
     */
    public byte[] build(byte[] request) throws GeneralSecurityException {
        // OCSPRequest ::= SEQUENCE { tbsRequest TBSRequest, optionalSignature [0] EXPLICIT Signature OPTIONAL }
        Tlv ocspRequest = Tlv.read(request, 0);
        Tlv tbsRequest = ocspRequest.children(request).get(0);
        byte[] certId = null;
        byte[] requestNonce = null;
        for (Tlv element : tbsRequest.children(request)) {
            if (element.tag == TAG_SEQUENCE && certId == null) {
                // requestList: SEQUENCE OF Request, Request ::= SEQUENCE { reqCert CertID, ... }
                Tlv firstRequest = element.children(request).get(0);
                certId = firstRequest.children(request).get(0).encoded(request);
            } else if (element.tag == TAG_CONTEXT_2) {
                // requestExtensions [2] EXPLICIT Extensions
                Tlv extensions = element.children(request).get(0);
                for (Tlv extension : extensions.children(request)) {
                    byte[] extensionId = extension.children(request).get(0).encoded(request);
                    if (Arrays.equals(OID_OCSP_NONCE, extensionId)) {
                        requestNonce = extension.encoded(request);
                    }
                }
            }
        }
        if (certId == null) {
            throw new IllegalArgumentException("No CertID found in the OCSP request");
        }
        lastRequestHadNonce = requestNonce != null;
        requestCount++;

        if (noBasicResponse) {
            return tlv(TAG_SEQUENCE, RESPONSE_STATUS_SUCCESSFUL);
        }

        if (otherCertificate) {
            // The serial number is the last element of the CertID
            certId[certId.length - 1] ^= (byte) 0xFF;
        }

        Instant now = Instant.now();

        byte[] status;
        if (certStatus == CertStatus.REVOKED) {
            status = tlv(TAG_CONTEXT_1, generalizedTime(now.minusSeconds(24 * 60 * 60)),
                    tlv(TAG_CONTEXT_0, CRL_REASON_KEY_COMPROMISE));
        } else {
            status = CERT_STATUS_GOOD;
        }
        byte[] singleResponse = tlv(TAG_SEQUENCE, certId, status, generalizedTime(now.plusSeconds(thisUpdateOffset)),
                tlv(TAG_CONTEXT_0, generalizedTime(now.plusSeconds(nextUpdateOffset))));

        byte[] responseNonce = null;
        switch (nonceMode) {
            case ECHO:
                responseNonce = requestNonce;
                break;
            case MISMATCH:
                if (requestNonce == null) {
                    byte[] value = new byte[16];
                    new SecureRandom().nextBytes(value);
                    responseNonce = tlv(TAG_SEQUENCE, OID_OCSP_NONCE, tlv(TAG_OCTET_STRING,
                            tlv(TAG_OCTET_STRING, value)));
                } else {
                    responseNonce = requestNonce.clone();
                    responseNonce[responseNonce.length - 1] ^= (byte) 0xFF;
                }
                break;
            case NONE:
                break;
        }

        // ResponseData ::= SEQUENCE { responderID [1] byName, producedAt, responses, responseExtensions [1] }
        List<byte[]> responseData = new ArrayList<>();
        responseData.add(tlv(TAG_CONTEXT_1, signerCertificate.getSubjectX500Principal().getEncoded()));
        responseData.add(generalizedTime(now));
        responseData.add(tlv(TAG_SEQUENCE, singleResponse));
        if (responseNonce != null) {
            responseData.add(tlv(TAG_CONTEXT_1, tlv(TAG_SEQUENCE, responseNonce)));
        }
        byte[] tbsResponseData = tlv(TAG_SEQUENCE, responseData.toArray(new byte[0][]));

        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(signerKey);
        signature.update(tbsResponseData);
        byte[] signatureValue = signature.sign();
        if (invalidSignature) {
            signatureValue[signatureValue.length - 1] ^= 0x01;
        }
        byte[] signatureBits = new byte[signatureValue.length + 1];
        System.arraycopy(signatureValue, 0, signatureBits, 1, signatureValue.length);

        // BasicOCSPResponse ::= SEQUENCE { tbsResponseData, signatureAlgorithm, signature, certs [0] }
        byte[] basicResponse = tlv(TAG_SEQUENCE, tbsResponseData, ALG_SHA256_WITH_RSA,
                tlv(TAG_BIT_STRING, signatureBits),
                tlv(TAG_CONTEXT_0, tlv(TAG_SEQUENCE, signerCertificate.getEncoded())));

        // OCSPResponse ::= SEQUENCE { responseStatus, responseBytes [0] EXPLICIT ResponseBytes }
        return tlv(TAG_SEQUENCE, RESPONSE_STATUS_SUCCESSFUL, tlv(TAG_CONTEXT_0,
                tlv(TAG_SEQUENCE, OID_OCSP_BASIC, tlv(TAG_OCTET_STRING, basicResponse))));
    }


    private static byte[] generalizedTime(Instant instant) {
        return tlv(TAG_GENERALIZED_TIME, GENERALIZED_TIME.format(instant).getBytes(StandardCharsets.US_ASCII));
    }


    private static byte[] tlv(int tag, byte[]... contents) {
        ByteArrayOutputStream value = new ByteArrayOutputStream();
        for (byte[] content : contents) {
            value.write(content, 0, content.length);
        }
        int length = value.size();
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        result.write(tag);
        if (length < 0x80) {
            result.write(length);
        } else if (length < 0x100) {
            result.write(0x81);
            result.write(length);
        } else if (length < 0x10000) {
            result.write(0x82);
            result.write(length >> 8);
            result.write(length & 0xFF);
        } else {
            result.write(0x83);
            result.write(length >> 16);
            result.write((length >> 8) & 0xFF);
            result.write(length & 0xFF);
        }
        byte[] valueBytes = value.toByteArray();
        result.write(valueBytes, 0, valueBytes.length);
        return result.toByteArray();
    }


    /*
     * Minimal DER reader, sufficient to extract the CertID and the nonce from an OCSP request.
     */
    private static final class Tlv {
        private final int tag;
        private final int start;
        private final int valueStart;
        private final int end;

        private Tlv(int tag, int start, int valueStart, int end) {
            this.tag = tag;
            this.start = start;
            this.valueStart = valueStart;
            this.end = end;
        }

        private static Tlv read(byte[] data, int offset) {
            int pos = offset;
            int tag = data[pos++] & 0xFF;
            int length = data[pos++] & 0xFF;
            if (length > 0x7F) {
                int lengthBytes = length & 0x7F;
                length = 0;
                for (int i = 0; i < lengthBytes; i++) {
                    length = (length << 8) | (data[pos++] & 0xFF);
                }
            }
            if (pos + length > data.length) {
                throw new IllegalArgumentException("Invalid DER encoding");
            }
            return new Tlv(tag, offset, pos, pos + length);
        }

        private List<Tlv> children(byte[] data) {
            List<Tlv> result = new ArrayList<>();
            int pos = valueStart;
            while (pos < end) {
                Tlv child = read(data, pos);
                result.add(child);
                pos = child.end;
            }
            return result;
        }

        private byte[] encoded(byte[] data) {
            return Arrays.copyOfRange(data, start, end);
        }
    }
}
