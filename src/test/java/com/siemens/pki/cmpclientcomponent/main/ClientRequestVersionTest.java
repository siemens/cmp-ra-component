/*
 *  Copyright (c) 2026 Siemens AG
 *
 *  Licensed under the Apache License, Version 2.0 (the "License"); you may
 *  not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 *  WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 *  SPDX-License-Identifier: Apache-2.0
 */
package com.siemens.pki.cmpclientcomponent.main;

import static org.junit.Assert.assertEquals;

import com.siemens.pki.cmpracomponent.configuration.CmpMessageInterface;
import com.siemens.pki.cmpracomponent.configuration.CredentialContext;
import com.siemens.pki.cmpracomponent.configuration.NestedEndpointContext;
import com.siemens.pki.cmpracomponent.configuration.VerificationContext;
import java.math.BigInteger;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cmp.CertConfirmContent;
import org.bouncycastle.asn1.cmp.CertStatus;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeaderBuilder;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.junit.Test;

public class ClientRequestVersionTest {
    private int requestVersion(final int responseVersion, final boolean explicitHash) throws Exception {
        final CmpMessageInterface config = new CmpMessageInterface() {
            public VerificationContext getInputVerification() {
                return null;
            }

            public NestedEndpointContext getNestedEndpointContext() {
                return null;
            }

            public CredentialContext getOutputCredentials() {
                return null;
            }

            public ReprotectMode getReprotectMode() {
                return ReprotectMode.strip;
            }

            public boolean getSuppressRedundantExtraCerts() {
                return false;
            }

            public boolean isCacheExtraCerts() {
                return false;
            }

            public boolean isMessageTimeDeviationAllowed(long deviation) {
                return true;
            }
        };
        final GeneralName peer = new GeneralName(new X500Name("CN=version-test"));
        final PKIMessage response = new PKIMessage(
                new PKIHeaderBuilder(responseVersion, peer, peer)
                        .setTransactionID(new DEROctetString(new byte[16]))
                        .setSenderNonce(new DEROctetString(new byte[16]))
                        .build(),
                new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE));
        final CertStatus status = new CertStatus(
                new byte[32],
                BigInteger.ZERO,
                null,
                explicitHash ? new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256) : null);
        final PKIBody confirmation =
                new PKIBody(PKIBody.TYPE_CERT_CONFIRM, CertConfirmContent.getInstance(new DERSequence(status)));
        return new ClientRequestHandler(null, null, config, null)
                .buildFurtherRequest(response, confirmation)
                .getHeader()
                .getPvno()
                .intValueExact();
    }

    @Test
    public void upgradesVersion2ForExplicitDigest() throws Exception {
        assertEquals(3, requestVersion(2, true));
    }

    @Test
    public void keepsVersion2ForImplicitDigest() throws Exception {
        assertEquals(2, requestVersion(2, false));
    }

    @Test
    public void preservesVersion3() throws Exception {
        assertEquals(3, requestVersion(3, false));
    }
}
