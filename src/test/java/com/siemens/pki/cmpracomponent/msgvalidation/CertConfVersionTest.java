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
package com.siemens.pki.cmpracomponent.msgvalidation;

import java.math.BigInteger;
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

public class CertConfVersionTest {
    private PKIMessage confirmation(final int pvno, final boolean explicitHash) {
        final CertStatus status = new CertStatus(
                new byte[32],
                BigInteger.ZERO,
                null,
                explicitHash ? new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256) : null);
        final GeneralName peer = new GeneralName(new X500Name("CN=version-test"));
        return new PKIMessage(
                new PKIHeaderBuilder(pvno, peer, peer).build(),
                new PKIBody(PKIBody.TYPE_CERT_CONFIRM, CertConfirmContent.getInstance(new DERSequence(status))));
    }

    @Test(expected = CmpValidationException.class)
    public void rejectsVersion2WithExplicitDigest() throws Exception {
        new MessageBodyValidator("test", (profile, type) -> false, null, null).validate(confirmation(2, true));
    }

    @Test
    public void acceptsVersion3WithExplicitDigest() throws Exception {
        new MessageBodyValidator("test", (profile, type) -> false, null, null).validate(confirmation(3, true));
    }

    @Test
    public void acceptsVersion2WithoutExplicitDigest() throws Exception {
        new MessageBodyValidator("test", (profile, type) -> false, null, null).validate(confirmation(2, false));
    }
}
