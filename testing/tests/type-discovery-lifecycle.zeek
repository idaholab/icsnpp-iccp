# @TEST-DOC: Verify conservative GetVariableAccessAttributes lifecycle state.
# @TEST-DOC: Invoke reuse becomes ambiguous, direction is enforced, connection
# @TEST-DOC: state is isolated, errors clear pending state, and later fully
# @TEST-DOC: correlated discovery activates only explicit site mappings.
#
# @TEST-EXEC: zeek -b ${PACKAGE}/__load__.zeek ${SCRIPTS}/gva-fixtures.zeek %INPUT
# @TEST-EXEC: zeek-cut uid action outcome list_name named_type < iccp_transfers.log > output
# @TEST-EXEC: btest-diff output

module ICCP;

function establish_tase2(c: connection)
    {
    event ICCP::presentation_message_v2(
        c, T, T, 2, 3, "2.2.1.0.1", "2.1.1", T, F, F, 32);
    event ICCP::acse_message(
        c, T, T, 0, "1.0.9506.2.3", -1, -1, -1,
        F, 0, F, T, 24);
    event ICCP::mms_message(
        c, T, T, 8, T, 16, -1, 0, 0, F, 0, "\x00", "\x01",
        0, "", "", 0, F, 0, "", "", 0, 0, "", 0, 0, 0,
        0, 0, 0, 0, 0, 0.0, "", 0);
    event ICCP::acse_message(
        c, F, T, 1, "1.0.9506.2.3", 0, -1, 0,
        F, 0, F, T, 24);
    event ICCP::mms_read_message_v3(
        c, T, 0, 8, 0, 1, 0, "", "Supported_Features", 1,
        0, 0, 0, "", 0, 0, 0, 0, 0, 0, 1);
    event ICCP::mms_read_message_v3(
        c, F, 1, 8, 0, 0, 0, "", "", 0,
        1, 0, 4, "\x04\xa0", 0, 0, 0, 0, 0, 0, 1);
    }

event zeek_init() &priority=-5
    {
    local c: connection = [
        $id=[$orig_h=192.0.2.10, $orig_p=49152/tcp,
             $resp_h=192.0.2.20, $resp_p=102/tcp],
        $orig=[$size=0, $state=TCP_ESTABLISHED, $flow_label=0],
        $resp=[$size=0, $state=TCP_ESTABLISHED, $flow_label=0],
        $start_time=network_time(), $duration=0secs, $service=set("iccp"),
        $history="", $uid="Ctype-lifecycle"
    ];
    local other: connection = [
        $id=[$orig_h=192.0.2.30, $orig_p=49153/tcp,
             $resp_h=192.0.2.40, $resp_p=102/tcp],
        $orig=[$size=0, $state=TCP_ESTABLISHED, $flow_label=0],
        $resp=[$size=0, $state=TCP_ESTABLISHED, $flow_label=0],
        $start_time=network_time(), $duration=0secs, $service=set("iccp"),
        $history="", $uid="Ctype-other"
    ];
    establish_tase2(c);
    establish_tase2(other);

    ICCP::configured_variable_types[c$id$resp_h, c$id$orig_h, 0, "", "PointA"] =
        "Data_RealQ";
    ICCP::configured_variable_types[c$id$resp_h, c$id$orig_h, 0, "", "PointC"] =
        "Data_State";
    ICCP::configured_variable_types[c$id$resp_h, c$id$orig_h, 0, "", "PointD"] =
        "Data_Discrete";
    ICCP::configured_variable_types[c$id$resp_h, c$id$orig_h, 0, "", "PointE"] =
        "Data_RealQ";
    ICCP::configured_variable_types[c$id$resp_h, c$id$orig_h, 0, "", "PointF"] =
        "Data_Real";
    ICCP::configured_variable_types[c$id$resp_h, c$id$orig_h, 0, "", "PointG"] =
        "Data_RealQ";
    ICCP::configured_variable_types[c$id$resp_h, c$id$orig_h, 0, "", "PointH"] =
        "Not_TASE2";

    ICCP::test_gva_request(c, T, 30, 0, "", "PointA");
    ICCP::test_gva_request(c, T, 30, 0, "", "PointB");
    ICCP::test_gva_response(c, F, 30, "Data_Real");
    ICCP::test_gva_request(c, T, 30, 0, "", "PointA");
    ICCP::test_gva_response(c, F, 30, "Data_RealQ");

    ICCP::test_gva_request(c, T, 31, 0, "", "PointC");
    ICCP::test_gva_response(c, T, 31, "Data_State");
    ICCP::test_gva_response(c, F, 31, "Data_State");

    ICCP::test_gva_request(c, T, 32, 0, "", "PointD");
    ICCP::test_gva_response(other, F, 32, "Data_Discrete");
    ICCP::test_gva_response(c, F, 32, "Data_Discrete");

    ICCP::test_gva_request(c, T, 33, 0, "", "PointE");
    event ICCP::mms_error_message(c, F, 2, 33, -1, 7, 3, -1, "");
    ICCP::test_gva_response(c, F, 33, "Data_RealQ");
    ICCP::test_gva_request(c, T, 34, 0, "", "PointA");
    ICCP::test_gva_response(c, F, 34, "Data_RealQ");

    # A same-direction error is not a valid terminal for the request.
    ICCP::test_gva_request(c, T, 35, 0, "", "PointF");
    event ICCP::mms_error_message(c, T, 2, 35, -1, 7, 3, -1, "");
    ICCP::test_gva_response(c, F, 35, "Data_Real");

    # A response before its request is unmatched and cannot poison fresh state.
    ICCP::test_gva_response(c, F, 36, "Data_RealQ");
    ICCP::test_gva_request(c, T, 36, 0, "", "PointG");
    ICCP::test_gva_response(c, F, 36, "Data_RealQ");

    # Address-form requests and unsupported named types cannot teach state.
    ICCP::test_gva_request(c, T, 37, 0, "", "PointH");
    ICCP::test_gva_response(c, F, 37, "Not_TASE2");
    ICCP::test_gva_request(c, T, 38, 0, "", "");
    ICCP::test_gva_response(c, F, 38, "Data_Real");
    ICCP::test_gva_request(c, T, 39, 0, "", "PointI");
    ICCP::test_gva_response(c, F, 39, "Data_Real");
    event connection_state_remove(c);
    }
