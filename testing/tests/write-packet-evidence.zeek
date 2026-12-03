# @TEST-DOC: Packet-derived Write request and response evidence is delivered
# @TEST-DOC: exactly once with bounded raw prefixes and their original lengths.
#
# @TEST-EXEC: bash ${SCRIPTS}/generate-synthetic-pcap input.pcap direct-mms-control-classification > /dev/null
# @TEST-EXEC: zeek -Cr input.pcap ${PACKAGE}/__load__.zeek %INPUT > output
# @TEST-EXEC: btest-diff output

module ICCP;

event ICCP::mms_write_evidence_v2(
    c: connection, is_orig: bool, pdu_type: count, invoke_id: int,
    access_choice: count, selector_scope: count,
    selector_domain: string, selector_name: string,
    target_count_known: bool, target_count: count, value_count: count,
    target_scopes: vector of count,
    target_domains: vector of string,
    target_names: vector of string,
    value_choices: vector of count,
    value_raws: vector of string,
    value_raw_lengths: vector of count,
    value_raw_truncated: vector of bool,
    value_integer_values: vector of int,
    value_floating_values: vector of double,
    value_boolean_values: vector of bool,
    value_string_values: vector of string,
    result_count: count,
    result_successes: vector of bool,
    result_errors: vector of int,
    provenance: count) &priority=-20
    {
    local first_raw_length: count = 0;
    local original_length: count = 0;
    local truncated = F;
    if ( |value_raws| > 0 ) first_raw_length = |value_raws[0]|;
    if ( |value_raw_lengths| > 0 ) original_length = value_raw_lengths[0];
    if ( |value_raw_truncated| > 0 ) truncated = value_raw_truncated[0];
    print fmt("dir=%s pdu=%d invoke=%d targets=%d values=%d raw=%d original=%d truncated=%s results=%d provenance=%d",
              is_orig, pdu_type, invoke_id, target_count,
              value_count, first_raw_length, original_length, truncated,
              result_count, provenance);
    }
