module ICCP;

export {
    global test_gva_request: function(
        c: connection, is_orig: bool, invoke_id: int,
        scope: count, domain: string, object_name: string);
    global test_gva_response: function(
        c: connection, is_orig: bool, invoke_id: int, type_name: string);
}

function test_gva_request(
    c: connection, is_orig: bool, invoke_id: int,
    scope: count, domain: string, object_name: string)
    {
    local empty = empty_type_description_signature();
    event mms_gva_message_v3(
        c, is_orig, 0, invoke_id, scope, domain, object_name,
        F, F, T, 0, empty$choices, empty$primary, empty$secondary,
        empty$child_counts, empty$packed, "", 0, 0, 1);
    }

function test_gva_response(
    c: connection, is_orig: bool, invoke_id: int, type_name: string)
    {
    local signature = expected_tase2_type_signature(type_name);
    event mms_gva_message_v3(
        c, is_orig, 1, invoke_id, 0, "", "", T, F, T, 0,
        signature$choices, signature$primary, signature$secondary,
        signature$child_counts, signature$packed,
        "", |signature$choices|, 0, 1);
    }
