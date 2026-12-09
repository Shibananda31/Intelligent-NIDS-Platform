##! Zeek site policy for Intelligent-NIDS-Platform
##! Enables JSON streaming output with ISO-8601 timestamps and Community ID v1

@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load base/frameworks/notice
@load policy/protocols/conn/community-id-logging

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;
redef CommunityID::seed = 0;
