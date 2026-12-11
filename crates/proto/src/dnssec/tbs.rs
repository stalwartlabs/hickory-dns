// Copyright 2015-2023 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! hash functions for DNSSEC operations

use alloc::{borrow::ToOwned, vec::Vec};

use super::rdata::sig::SigInput;
use crate::{
    error::{ProtoError, ProtoResult},
    rr::{DNSClass, Name, Record},
    serialize::binary::{BinEncodable, BinEncoder, NameEncoding},
};

/// Data To Be Signed.
pub struct TBS(Vec<u8>);

impl TBS {
    /// Returns the to-be-signed serialization of the given record set using the information
    /// provided from the SIG record.
    ///
    /// # Arguments
    ///
    /// * `name` - labels of the record to sign
    /// * `dns_class` - DNSClass of the RRSet, i.e. IN
    /// * `input` - `SigInput` data used to create the signature
    /// * `records` - RRSet records to sign with the information in the `rrsig`
    ///
    /// # Return
    ///
    /// binary hash of the RRSet with the information from the RRSIG record
    pub fn from_input<'a>(
        name: &Name,
        dns_class: DNSClass,
        input: &SigInput,
        records: impl Iterator<Item = &'a Record>,
    ) -> ProtoResult<Self> {
        Self::new(name, dns_class, input, records)
    }

    /// Returns the to-be-signed serialization of the given record set.
    ///
    /// # Arguments
    ///
    /// * `name` - RRset record name
    /// * `dns_class` - DNSClass, i.e. IN, of the records
    /// * `input` - the input data used to create the signature
    /// * `records` - RRSet to hash
    ///
    /// # Returns
    ///
    /// the binary hash of the specified RRSet and associated information
    #[allow(clippy::too_many_arguments)]
    fn new<'a>(
        name: &Name,
        dns_class: DNSClass,
        input: &SigInput,
        records: impl Iterator<Item = &'a Record>,
    ) -> ProtoResult<Self> {
        let mut rdata_buf = Vec::new();
        let mut rdata_spans = Vec::new();
        {
            let mut rdata_encoder = BinEncoder::new(&mut rdata_buf);
            rdata_encoder.set_canonical_form(true);
            rdata_encoder.set_name_encoding(NameEncoding::Uncompressed);
            for record in records.filter(|record| {
                dns_class == record.dns_class
                    && input.type_covered == record.record_type()
                    && name == &record.name
            }) {
                let start = rdata_encoder.offset();
                record.data.emit(&mut rdata_encoder)?;
                rdata_spans.push(start..rdata_encoder.offset());
            }
        }

        rdata_spans
            .sort_unstable_by(|a, b| rdata_buf.get(a.clone()).cmp(&rdata_buf.get(b.clone())));
        rdata_spans.dedup_by(|a, b| rdata_buf.get(a.clone()) == rdata_buf.get(b.clone()));

        let name = determine_name(name, input.num_labels)?;

        // TODO: rather than buffering here, use the Signer/Verifier? might mean fewer allocations...
        let mut buf = Vec::new();
        let mut encoder = BinEncoder::new(&mut buf);
        // Encode records using DNSSEC canonical form. This affects how names inside RDATA are
        // encoded.
        encoder.set_canonical_form(true);
        // Disable name compression. Encoding of other fields may switch to use lowercase names
        // as well.
        encoder.set_name_encoding(NameEncoding::Uncompressed);

        //          signed_data = RRSIG_RDATA | RR(1) | RR(2)...  where
        //
        //             "|" denotes concatenation
        //
        //             RRSIG_RDATA is the wire format of the RRSIG RDATA fields
        //                with the Signature field excluded and the Signer's Name
        //                in canonical form.
        input.emit(&mut encoder)?;

        // construct the rrset signing data
        for rdata in rdata_spans
            .into_iter()
            .filter_map(|span| rdata_buf.get(span))
        {
            //             RR(i) = name | type | class | OrigTTL | RDATA length | RDATA
            //
            //                name is calculated according to the function in the RFC 4035
            {
                let mut encoder_name =
                    encoder.with_name_encoding(NameEncoding::UncompressedLowercase);
                name.emit(&mut encoder_name)?;
            }
            //
            //                type is the RRset type and all RRs in the class
            input.type_covered.emit(&mut encoder)?;
            //
            //                class is the RRset's class
            dns_class.emit(&mut encoder)?;
            //
            //                OrigTTL is the value from the RRSIG Original TTL field
            encoder.emit_u32(input.original_ttl)?;
            //
            //                RDATA length and RDATA, already in canonical form and order
            let rdata_length = u16::try_from(rdata.len())
                .map_err(|_| ProtoError::from("RDATA length exceeds u16::MAX"))?;
            encoder.emit_u16(rdata_length)?;
            encoder.emit_vec(rdata)?;
        }

        Ok(Self(buf))
    }
}

impl<'a> From<&'a [u8]> for TBS {
    fn from(slice: &'a [u8]) -> Self {
        Self(slice.to_owned())
    }
}

impl AsRef<[u8]> for TBS {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

/// [RFC 4035](https://tools.ietf.org/html/rfc4035), DNSSEC Protocol Modifications, March 2005
///
/// ```text
///
/// 5.3.2.  Reconstructing the Signed Data
///             ...
///             To calculate the name:
///                let rrsig_labels = the value of the RRSIG Labels field
///
///                let fqdn = RRset's fully qualified domain name in
///                                canonical form
///
///                let fqdn_labels = Label count of the fqdn above.
///
///                if rrsig_labels = fqdn_labels,
///                    name = fqdn
///
///                if rrsig_labels < fqdn_labels,
///                   name = "*." | the rightmost rrsig_label labels of the
///                                 fqdn
///
///                if rrsig_labels > fqdn_labels
///                   the RRSIG RR did not pass the necessary validation
///                   checks and MUST NOT be used to authenticate this
///                   RRset.
///
///    The canonical forms for names and RRsets are defined in [RFC4034].
/// ```
fn determine_name(name: &Name, num_labels: u8) -> Result<Name, ProtoError> {
    //             To calculate the name:
    //                let rrsig_labels = the value of the RRSIG Labels field
    //
    //                let fqdn = RRset's fully qualified domain name in
    //                                canonical form
    //
    //                let fqdn_labels = Label count of the fqdn above.
    let fqdn_labels = name.num_labels();
    //                if rrsig_labels = fqdn_labels,
    //                    name = fqdn

    if fqdn_labels == num_labels {
        return Ok(name.clone());
    }
    //                if rrsig_labels < fqdn_labels,
    //                   name = "*." | the rightmost rrsig_label labels of the
    //                                 fqdn
    if num_labels < fqdn_labels {
        let mut star_name: Name = Name::from_labels(vec![b"*" as &[u8]]).unwrap();
        let rightmost = name.trim_to(num_labels as usize);
        if !rightmost.is_root() {
            star_name = star_name.append_name(&rightmost)?;
            return Ok(star_name);
        }
        return Ok(star_name);
    }
    //
    //                if rrsig_labels > fqdn_labels
    //                   the RRSIG RR did not pass the necessary validation
    //                   checks and MUST NOT be used to authenticate this
    //                   RRset.

    Err(format!("could not determine name from {name}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dnssec::Algorithm,
        rr::{RData, RecordType, SerialNumber, rdata::MX},
    };

    fn mx_tbs(exchanges: &[&str]) -> TBS {
        let origin = Name::from_ascii("tcs.com.").unwrap();
        let input = SigInput {
            type_covered: RecordType::MX,
            algorithm: Algorithm::RSASHA256,
            num_labels: origin.num_labels(),
            original_ttl: 300,
            sig_expiration: SerialNumber(5),
            sig_inception: SerialNumber(0),
            key_tag: 58213,
            signer_name: origin.clone(),
        };
        let rrset = exchanges
            .iter()
            .map(|exchange| {
                Record::from_rdata(
                    origin.clone(),
                    300,
                    RData::MX(MX::new(10, Name::from_ascii(exchange).unwrap())),
                )
            })
            .collect::<Vec<_>>();
        TBS::from_input(&origin, DNSClass::IN, &input, rrset.iter()).unwrap()
    }

    // RDATA names differing only in case sort by their lowercased canonical form (RFC 4034 6.3)
    #[test]
    fn test_canonical_order_ignores_rdata_name_case() {
        let mixed = mx_tbs(&[
            "inblrg01.tcs.com.",
            "Inblrg04.tcs.com.",
            "inblrg03.tcs.com.",
        ]);
        let lower = mx_tbs(&[
            "inblrg01.tcs.com.",
            "inblrg03.tcs.com.",
            "inblrg04.tcs.com.",
        ]);
        assert_eq!(mixed.as_ref(), lower.as_ref());
    }

    // records with identical canonical RDATA are signed once (RFC 4034 6.3)
    #[test]
    fn test_canonical_rrset_drops_duplicates() {
        let duplicated = mx_tbs(&[
            "inblrg03.tcs.com.",
            "Inblrg01.tcs.com.",
            "inblrg01.tcs.com.",
        ]);
        let unique = mx_tbs(&["inblrg01.tcs.com.", "inblrg03.tcs.com."]);
        assert_eq!(duplicated.as_ref(), unique.as_ref());
    }
}
