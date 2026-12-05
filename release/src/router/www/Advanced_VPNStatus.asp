<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<html xmlns:v>
<head>
<meta http-equiv="X-UA-Compatible" content="IE=Edge"/>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta HTTP-EQUIV="Pragma" CONTENT="no-cache">
<meta HTTP-EQUIV="Expires" CONTENT="-1">
<link rel="shortcut icon" href="images/favicon.png">
<link rel="icon" href="images/favicon.png">
<title><#Web_Title#> - VPN Status</title>
<link rel="stylesheet" type="text/css" href="index_style.css">
<link rel="stylesheet" type="text/css" href="form_style.css">

<style>
	.statcell { width:25% !important; text-align:left !important; }
	.FormTable_table.ipsecStatistics { table-layout:fixed; }
	.FormTable_table.ipsecStatistics th.statcell { width:20% !important; text-align:left; }
	.FormTable_table.ipsecStatistics td.statcell { width:30% !important; }
	.FormTable_table.ipsecStatistics td { text-align:left; word-wrap:break-word; overflow-wrap:anywhere; }
</style>

<script language="JavaScript" type="text/javascript" src="/state.js"></script>
<script language="JavaScript" type="text/javascript" src="/general.js"></script>
<script language="JavaScript" type="text/javascript" src="/popup.js"></script>
<script language="JavaScript" type="text/javascript" src="/help.js"></script>
<script language="JavaScript" type="text/javascript" src="/js/jquery.js"></script>
<script>
wan_route_x = '<% nvram_get("wan_route_x"); %>';
wan_nat_x = '<% nvram_get("wan_nat_x"); %>';
wan_proto = '<% nvram_get("wan_proto"); %>';
var openconnect_cli_nvram_support = '<% nvram_get("openconnect_cli_support"); %>' == '1';
var openconnect_support = isSupport("openconnect") || openconnect_cli_nvram_support || '<% nvram_get("openconnect_support"); %>' == '1';
var openconnect_cli_support = openconnect_cli_nvram_support || openconnect_support;

var overlib_str0 = new Array();	//Viz add 2013.04 for record longer VPN client username/pwd
var overlib_str1 = new Array();	//Viz add 2013.04 for record longer VPN client username/pwd
vpnc_clientlist_array = decodeURIComponent('<% nvram_char_to_ascii("","vpnc_clientlist"); %>');

function initial(){
	show_menu();

	if (openvpnd_support || openconnect_cli_support) {
		setTimeout("refreshData()",1000);
	}
	
	if (!openvpnd_support) {
		showhide("server1", 0);
		showhide("server2", 0);
		showhide("client1", 0);
		showhide("client2", 0);
		showhide("client3", 0);
		showhide("client4", 0);
		showhide("client5", 0);
	}

	if (based_modelid == "RT-AC68U" || based_modelid == "DSL-AC68U") {
		showhide("client3", 0);
		showhide("client4", 0);
		showhide("client5", 0);
	}

	if (!ipsec_srv_support)
		showhide("ipsecsrv", 0);

	if (!ipsec_cli_support)
		showhide("ipsecclnt", 0);

	if (ipsec_srv_support || ipsec_cli_support)
		setTimeout("refresh_ipsec_data()",1200);

	if (!openconnect_cli_support) {
		showhide("openconnect1", 0);
		showhide("openconnect2", 0);
	}
}


function refreshData(){
	$.ajax({
		url: 'ajax_vpn_status.asp',
		dataType: 'script',
		error: function(xhr){
			setTimeout("refreshData()",2000);
		},
		success: function(response){
			displayData();
		}
	});
}

function displayData(){
	var state_srv_run = " - Running";
	var state_srv_stop = " - <span style=\"background-color: transparent; color: white;\">Stopped</span>";
	var state_clnt_ced = " - Connected";
	var state_clnt_cing = " - Connecting...";
	var state_clnt_err = " - Error connecting";
	var state_clnt_disc = " - <span style=\"background-color: transparent; color: white;\">Stopped</span>";
	var state_desc, tmp;
	var max_unit;

	if (based_modelid == "RT-AC68U" || based_modelid == "DSL-AC68U")
		max_unit = 2;
	else
		max_unit = 5;

	if (openvpnd_support) {
		if (server1pid > 0)
			document.getElementById("server1_Block_Running").innerHTML = state_srv_run;
		else
			document.getElementById("server1_Block_Running").innerHTML = state_srv_stop;

		if (server2pid > 0)
			document.getElementById("server2_Block_Running").innerHTML = state_srv_run;
		else
			document.getElementById("server2_Block_Running").innerHTML = state_srv_stop;

		for (var unit = 1; unit < max_unit + 1; unit++) {
			switch (unit) {
				case 1:
					client_state = vpnc_state_t1;
					client_errno = vpnc_errno_t1;
					tmp = "<% nvram_get("vpn_client1_addr"); %>";
					client_server = " ("+ tmp.shorter(42) +
					                " <% nvram_get("vpn_client1_proto"); %>" +
					                ":<% nvram_get("vpn_client1_port"); %>)";
					client_desc = "<span style=\"background-color: transparent; color: white;\"><% nvram_get("vpn_client1_desc"); %></span>";
					break;
				case 2:
					client_state = vpnc_state_t2;
					client_errno = vpnc_errno_t2;
					tmp = "<% nvram_get("vpn_client2_addr"); %>";
					client_server = " ("+ tmp.shorter(42) + 
					                " <% nvram_get("vpn_client2_proto"); %>" +
					                ":<% nvram_get("vpn_client2_port"); %>)";
					client_desc = "<span style=\"background-color: transparent; color: white;\"><% nvram_get("vpn_client2_desc"); %></span>";
					break;
			}

			switch (client_state) {
				case "0":
					document.getElementById("client"+unit+"_Block_Running").innerHTML = client_desc + state_clnt_disc;
					break;
				case "1":
					document.getElementById("client"+unit+"_Block_Running").innerHTML = client_desc + state_clnt_cing + client_server;
					break;
				case "2":
					document.getElementById("client"+unit+"_Block_Running").innerHTML = client_desc + state_clnt_ced + client_server;
					break;
				case "-1":
					code = state_clnt_err;
					if (client_errno == 1 || client_errno == 2 || client_errno == 3)
						code += " - <#vpn_openvpn_conflict#>";
					else if(client_errno == 4 || client_errno == 5 || client_errno == 6)
						code += " - <#qis_fail_desc1#>";
					document.getElementById("client"+unit+"_Block_Running").innerHTML = client_desc + code;
					break;
			}
		}        

		parseStatus(vpn_server1_status, "server1_Block", "", "");
		parseStatus(vpn_server2_status, "server2_Block", "", "");
		parseStatus(vpn_client1_status, "client1_Block", vpn_client1_ip, vpn_client1_rip);
		parseStatus(vpn_client2_status, "client2_Block", vpn_client2_ip, vpn_client2_rip);

		if (based_modelid != "RT-AC68U" && based_modelid != "DSL-AC68U") {
			parseStatus(vpn_client3_status, "client3_Block", vpn_client3_ip, vpn_client3_rip);
			parseStatus(vpn_client4_status, "client4_Block", vpn_client4_ip, vpn_client4_rip);
			parseStatus(vpn_client5_status, "client5_Block", vpn_client5_ip, vpn_client5_rip);
		}
	}

	if(ipsec_srv_support) {
		if('<% nvram_get("ipsec_server_enable"); %>' == "1")
			document.getElementById("ipsec_srv_Block_Running").innerHTML = state_srv_run;
		else
			document.getElementById("ipsec_srv_Block_Running").innerHTML = state_srv_stop;
	}

	if ( (vpnc_support) && (vpnc_clientlist_array != "") ) {
		show_vpnc_rulelist();
	}

	if(openconnect_cli_support) {
		/* OpenConnect Client 1 */
		var oc1_state = openconnect_client1_state || "0";
		var oc1_errno = openconnect_client1_errno;
		var oc1_server = openconnect_client1_server;
		var oc1_protocol = openconnect_client1_protocol || "anyconnect";
		
		switch(oc1_state) {
			case "0": /* Stopped */
				document.getElementById("openconnect1_Block_Running").innerHTML = state_clnt_disc;
				break;
			case "1": /* Connecting */
				document.getElementById("openconnect1_Block_Running").innerHTML = state_clnt_cing + " (" + oc1_server + " - " + oc1_protocol + ")";
				break;
			case "2": /* Connected */
				document.getElementById("openconnect1_Block_Running").innerHTML = state_clnt_ced + " (" + oc1_server + " - " + oc1_protocol + ")";
				parseOpenConnectStatus(1, openconnect_client1_addr, openconnect_client1_rip);
				break;
			case "-1": /* Error */
				var err_msg = state_clnt_err;
				if(oc1_errno == "1") err_msg += " - Authentication failed";
				else if(oc1_errno == "2") err_msg += " - Server unreachable";
				else if(oc1_errno == "3") err_msg += " - Certificate error";
				else if(oc1_errno == "4") err_msg += " - Configuration error";
				else if(oc1_errno == "5") err_msg += " - Connection lost";
				document.getElementById("openconnect1_Block_Running").innerHTML = err_msg;
				break;
		}
		
		/* OpenConnect Client 2 */
		var oc2_state = openconnect_client2_state || "0";
		var oc2_errno = openconnect_client2_errno;
		var oc2_server = openconnect_client2_server;
		var oc2_protocol = openconnect_client2_protocol || "anyconnect";
		
		switch(oc2_state) {
			case "0": /* Stopped */
				document.getElementById("openconnect2_Block_Running").innerHTML = state_clnt_disc;
				break;
			case "1": /* Connecting */
				document.getElementById("openconnect2_Block_Running").innerHTML = state_clnt_cing + " (" + oc2_server + " - " + oc2_protocol + ")";
				break;
			case "2": /* Connected */
				document.getElementById("openconnect2_Block_Running").innerHTML = state_clnt_ced + " (" + oc2_server + " - " + oc2_protocol + ")";
				parseOpenConnectStatus(2, openconnect_client2_addr, openconnect_client2_rip);
				break;
			case "-1": /* Error */
				var err_msg = state_clnt_err;
				if(oc2_errno == "1") err_msg += " - Authentication failed";
				else if(oc2_errno == "2") err_msg += " - Server unreachable";
				else if(oc2_errno == "3") err_msg += " - Certificate error";
				else if(oc2_errno == "4") err_msg += " - Configuration error";
				else if(oc2_errno == "5") err_msg += " - Connection lost";
				document.getElementById("openconnect2_Block_Running").innerHTML = err_msg;
				break;
		}
	} else {
		showhide("openconnect1", 0);
		showhide("openconnect2", 0);
	}

	setTimeout("refreshData()",2000);
}


function applyRule(){
	showLoading();
	document.form.submit();
}



function parseStatus(text, block, ipaddress, ripaddress){
	document.getElementById(block).innerHTML = "";
	var code = "";

	var lines = text.split('>');
	var staticStats = false;

	var routeTableEntries = new Array();
	var clientTableEntries = new Array();
	var statsTableEntries = new Array();
	var staticstatsTableEntries = new Array();

	var clientPtr = 0;
	var routePtr = 0;
	var statsPtr = 0;
	var staticstatsPtr = 0;

// Parse data
	for (i = 0; text != '' && i < lines.length; ++i)
	{
		var done = false;

		var fields = lines[i].split(',');
		if (fields.length == 0) continue;

		switch (fields[0])
		{
		case "TITLE":
			break;
                case "TIME":
                case "Updated":
			break;
		case "HEADER":
			switch (fields[1])
			{
			case "CLIENT_LIST":
				clientTableHeaders = fields.slice(2,fields.length);
				break;
			case "ROUTING_TABLE":
				routeTableHeaders = fields.slice(2,fields.length-1);
				break;
			default:
				break;
			}
			break;
		case "CLIENT_LIST":
			clientTableEntries[clientPtr++] = fields.slice(1,fields.length);
			break;
		case "ROUTING_TABLE":
			routeTableEntries[routePtr++] = fields.slice(1,fields.length-1);
			break;
//		case "GLOBAL_STATS":
//			statsTableEntries[statsPtr++] = fields.slice(1);
//			break;
		case "OpenVPN STATISTICS":
			staticStats = true;
			break;
		case "END":
			done = true;
			break;
		default:
			if (staticStats)
			{
				staticstatsTableEntries[staticstatsPtr++] = fields;
			}
			break;
		}
		if (done) break;
	}


/* Spit it out */

/*** Clients ***/

	if (clientPtr > 0) {
		code = '<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable_table"><thead><tr><td colspan="6">Clients</td></tr></thead><tr>';

// Headers
		// Username, Common Name
		code +='<th style="width:25%;text-align:left;">' + htmlEnDeCode.htmlEncode(clientTableHeaders[8]) + '<br><span style="color: cyan; background: transparent;">' + htmlEnDeCode.htmlEncode(clientTableHeaders[0]) + '</span></th>';
		// Real IPv4, merged with Virtual IPv4
		code +='<th style="width:26%;text-align:left;">' + htmlEnDeCode.htmlEncode(clientTableHeaders[1]) + '<br><span style="color: cyan; background: transparent;">' + htmlEnDeCode.htmlEncode(clientTableHeaders[2]) + '</span></th>';
		// dl/up amount
		code +='<th style="width:15%;text-align:left;">' + htmlEnDeCode.htmlEncode(clientTableHeaders[4].replace("Bytes","MBytes")) + '</th>';
		code +='<th style="width:15%;text-align:left;">' + htmlEnDeCode.htmlEncode(clientTableHeaders[5].replace("Bytes","MBytes")) + '</th>';
		// Connected since
		code +='<th style="width:19%;text-align:left;">' + htmlEnDeCode.htmlEncode(clientTableHeaders[6]) + '<br><span style="color: cyan; background: transparent;">' + htmlEnDeCode.htmlEncode(clientTableHeaders[11]) + '</span></th>';
		code += '</tr>';

// Clients
		for (i = 0; i < clientTableEntries.length; ++i)
		{
			code += '<tr>';
			// Common Name, Username
			if (clientTableEntries[i][8] == "UNDEF") {
				clientTableEntries[i][8] = "";
			}
			code += '<td style="vertical-align:top; white-space:nowrap; text-align:left;">' + htmlEnDeCode.htmlEncode(clientTableEntries[i][8]) + '<br><span style="color: cyan; background: transparent;">' + htmlEnDeCode.htmlEncode(clientTableEntries[i][0]) +'</span></td>';
			// Real IP, Virtual IP
			code += '<td style="vertical-align:top; text-align:left;">' + htmlEnDeCode.htmlEncode(clientTableEntries[i][1]) + '<br><span style="color: cyan; background: transparent;">' + htmlEnDeCode.htmlEncode(clientTableEntries[i][2]) +'</span></td>';
			// dl/up amount
			code += '<td style="vertical-align:top; text-align:left;">' + Number(clientTableEntries[i][4]/1024/1024).toFixed(2).toLocaleString() + '</td>';
			code += '<td style="vertical-align:top; text-align:left;">' + Number(clientTableEntries[i][5]/1024/1024).toFixed(2).toLocaleString() + '</td>';
			// Connected Since
			code += '<td style="vertical-align:top; text-align:left;">' + htmlEnDeCode.htmlEncode(clientTableEntries[i][6]) + '<br><span style="color: cyan; background: transparent;">' + htmlEnDeCode.htmlEncode(clientTableEntries[i][11]) +'</span></td>';
			code += '</tr>';
		}
		code += '</table><br>';
		document.getElementById(block).innerHTML += code;
	}

/*** Routes ***/

	if (routePtr > 0) {
		code = '<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable_table"><thead><tr><td colspan="' + routeTableHeaders.length + '">Routes</td></tr></thead><tr>';

		// Headers
		for (i = 0; i < routeTableHeaders.length; ++i)
		{
			code +='<th style="text-align:left;">' + htmlEnDeCode.htmlEncode(routeTableHeaders[i]) + '</th>';
		}
		code += '</tr>';

		// Routes
		for (i = 0; i < routeTableEntries.length; ++i)
		{
			code += '<tr>';
			for (j = 0; j < routeTableEntries[i].length; ++j)
			{
				code += '<td style="white-space:nowrap; text-align:left;">' + htmlEnDeCode.htmlEncode(routeTableEntries[i][j]) + '</td>';
			}
			code += '</tr>';
		}
		code += '</table><br>';
		document.getElementById(block).innerHTML += code;
	}

	// Reset it, since we don't know which block we'll show next
	code = "";


/*** Stats ***/

	if (statsPtr > 0) {
		code += '<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable_table"><thead><tr><td colspan="4">Statistics</td></tr></thead>';

		for (i = 0; i < statsTableEntries.length; ++i)
		{
			if (i % 2 == 0) code += '<tr>';
			code += '<th class="statcell">' + htmlEnDeCode.htmlEncode(statsTableEntries[i][0]) +'</th>';
			code += '<td class="statcell">' + Number(statsTableEntries[i][1]).toLocaleString() +'</td>';
			if (i % 2 == 1) code += '</tr>';
		}
		if (i % 2 == 0) code += '</tr>';
		code += '</table>';
	}


/*** Static Stats ***/

	if (staticstatsPtr > 0) {
		code += '<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable_table"><thead><tr><td colspan="4">Statistics</td></tr></thead>';

		if (ipaddress != "") {
			code += '<tr><th class="statcell">Public IP</th>';
			code += '<td class="statcell">' + htmlEnDeCode.htmlEncode(ripaddress) +'</td>';
			code += '<th class="statcell">Local IP</th>';
			code += '<td class="statcell">' + htmlEnDeCode.htmlEncode(ipaddress) +'</td></tr>';
		}

		for (i = 0; i < staticstatsTableEntries.length; ++i)
		{
			if (i % 2 == 0) code += '<tr>';
			code += '<th class="statcell">' + htmlEnDeCode.htmlEncode(staticstatsTableEntries[i][0]) +'</th>';
			code += '<td class="statcell">' + Number(staticstatsTableEntries[i][1]).toLocaleString() +'</td>';
			if (i % 2 == 1) code += '</tr>';
		}
		if (i % 2 == 0) code += '</tr>';
		code += '</table>';
	}
	document.getElementById(block).innerHTML += code;
}


function getIPSecProfileDescription(connectionName){
	var profileSlot = connectionName.match(/_c([1-5])$/);
	if(!profileSlot)
		return connectionName;
	return connectionName.split("_c" + profileSlot[1])[0];
}

function formatIPSecBytes(value){
	var bytes = Number(value);
	if(!isFinite(bytes) || bytes < 0)
		return "";
	if(bytes < 1024)
		return bytes.toLocaleString() + (bytes == 1 ? " Byte" : " Bytes");

	var units = ["KB", "MB", "GB", "TB", "PB"];
	var unit = -1;
	do {
		bytes /= 1024;
		unit++;
	} while(bytes >= 1024 && unit < units.length - 1);

	var decimals = bytes >= 1000 ? 0 : (bytes >= 10 ? 1 : 2);
	return bytes.toFixed(decimals) + " " + units[unit];
}

function humanizeIkeProposal(proposal){
	var components = proposal.split("/");
	var details = [];
	var dhGroups = {
		MODP_768: 1, MODP_1024: 2, MODP_1536: 5,
		MODP_2048: 14, MODP_3072: 15, MODP_4096: 16,
		MODP_6144: 17, MODP_8192: 18,
		ECP_256: 19, ECP_384: 20, ECP_521: 21,
		MODP_1024_160: 22, MODP_2048_224: 23, MODP_2048_256: 24,
		ECP_192: 25, ECP_224: 26, ECP_224_BP: 27,
		ECP_256_BP: 28, ECP_384_BP: 29, ECP_512_BP: 30,
		CURVE_25519: 31, CURVE_448: 32,
		GOST3410_256: 33, GOST3410_512: 34
	};
	for(var i = 0; i < components.length; i++) {
		var component = components[i];
		var label;
		if(component.indexOf("PRF_") == 0) {
			label = "PRF";
			component = component.substring(4);
		}
		else if(i == 0)
			label = "Encryption";
		else if(component.indexOf("HMAC_") == 0 || component.indexOf("AES_XCBC_") == 0 || component.indexOf("AES_CMAC_") == 0 || component.indexOf("SHA") == 0 || component.indexOf("MD5") == 0 || component == "NONE")
			label = "Integrity";
		else if(dhGroups[component])
			label = "Diffie-Hellman Group " + dhGroups[component];
		else
			label = "Key exchange group";
		details.push(label + ": " + component.replace(/_/g, "-"));
	}
	return details.join(" | ");
}

function parseIPSecData(profileName){
	var connectionType = (profileName == "Host-to-Net" || profileName == "Host-to-Netv2" ? "Remote Access" : "Site-to-Site");
	var statusText = ["", "<#Connected#>", "<#Connecting_str#>", "<#Connecting_str#>"];
	var profileName_array = ipsec_connect_status_array[profileName].split("<");
	for (i = 0; i < profileName_array.length; i += 1) {
		if(profileName_array[i] != "") {
			var profileName_col = profileName_array[i].split(">");
			var isServerProfile = profileName_col[15] == "server" || profileName == "Host-to-Net" || profileName == "Host-to-Netv2";
			var description = getIPSecProfileDescription(profileName_col[14] || "") || profileName_col[0] || "IPsec";
			var status = statusText[profileName_col[1]] || "";
			var emptyStatePanel = document.getElementById(isServerProfile ? "ipsec_srv_Empty" : "ipsec_cli_Empty");
			if(emptyStatePanel)
				emptyStatePanel.style.display = "none";
			var connectionTable = document.createElement("table");
			connectionTable.width = "100%";
			connectionTable.border = "1";
			connectionTable.align = "center";
			connectionTable.cellPadding = "4";
			connectionTable.cellSpacing = "0";
			connectionTable.borderColor = "#6b8fa3";
			connectionTable.className = "FormTable";
			connectionTable.style.marginBottom = "20px";

			var connectionHead = document.createElement("thead");
			var connectionTitleRow = document.createElement("tr");
			var connectionTitle = document.createElement("td");
			connectionTitle.appendChild(document.createTextNode("IPSec " + (isServerProfile ? "Server " : "Client ") + description));
			if(status) {
				var connectionStatus = document.createElement("span");
				connectionStatus.style.background = "transparent";
				connectionStatus.style.color = "#FFCC00";
				connectionStatus.textContent = " - " + status;
				connectionTitle.appendChild(connectionStatus);
			}
			connectionTitleRow.appendChild(connectionTitle);
			connectionHead.appendChild(connectionTitleRow);
			connectionTable.appendChild(connectionHead);

			var connectionBody = document.createElement("tbody");
			var connectionRow = document.createElement("tr");
			var connectionCell = document.createElement("td");
			connectionCell.style.border = "none";
			connectionCell.style.borderBottom = "1px solid #000";

			var detailsTable = document.createElement("table");
			detailsTable.width = "100%";
			detailsTable.border = "1";
			detailsTable.align = "center";
			detailsTable.cellPadding = "4";
			detailsTable.cellSpacing = "0";
			detailsTable.borderColor = "#6b8fa3";
			detailsTable.className = "FormTable_table ipsecStatistics";

			var detailsColumnWidths = ["20%", "30%", "20%", "30%"];
			var detailsColumns = document.createElement("colgroup");
			for(var columnIndex = 0; columnIndex < detailsColumnWidths.length; columnIndex++) {
				var detailsColumn = document.createElement("col");
				detailsColumn.style.width = detailsColumnWidths[columnIndex];
				detailsColumns.appendChild(detailsColumn);
			}
			detailsTable.appendChild(detailsColumns);

			var detailsHead = document.createElement("thead");
			var detailsTitleRow = document.createElement("tr");
			var detailsTitle = document.createElement("td");
			detailsTitle.colSpan = 4;
			detailsTitle.textContent = "Statistics";
			detailsTitleRow.appendChild(detailsTitle);
			detailsHead.appendChild(detailsTitleRow);
			detailsTable.appendChild(detailsHead);

			var detailsBody = document.createElement("tbody");
			var addStatisticsRow = function(label1, value1, label2, value2, wide) {
				var statsRow = document.createElement("tr");
				var labelCell = document.createElement("th");
				var valueCell = document.createElement("td");
				labelCell.className = "statcell";
				labelCell.textContent = label1;
				valueCell.className = "statcell";
				valueCell.textContent = value1 || "";
				statsRow.appendChild(labelCell);
				statsRow.appendChild(valueCell);
				if(wide)
					valueCell.colSpan = 3;
				else {
					var secondLabel = document.createElement("th");
					var secondValue = document.createElement("td");
					secondLabel.className = "statcell";
					secondLabel.textContent = label2;
					secondValue.className = "statcell";
					secondValue.textContent = value2 || "";
					statsRow.appendChild(secondLabel);
					statsRow.appendChild(secondValue);
				}
				detailsBody.appendChild(statsRow);
			};
			var bytesIn = profileName_col[8] ? formatIPSecBytes(profileName_col[8]) : "";
			var bytesOut = profileName_col[9] ? formatIPSecBytes(profileName_col[9]) : "";
			var selectorParts = (profileName_col[12] || "").split("===");
			var localSelectors = "";
			var remoteSelectors = "";
			if(selectorParts.length > 1) {
				localSelectors = selectorParts.shift().replace(/^\S+\{\d+\}:\s*/, "").trim().replace(/\s+/g, ", ");
				remoteSelectors = selectorParts.join("===").trim().replace(/\s+/g, ", ");
			}
			var modeValue = connectionType + (profileName_col[10] ? " (" + profileName_col[10] + ")" : "");
			addStatisticsRow("Mode", modeValue, "Peer IP", profileName_col[0]);
			addStatisticsRow("Access time", profileName_col[2], "Remote Identity", profileName_col[3]);
			if(profileName_col[4] && profileName_col[13])
				addStatisticsRow("IKE Reauthentication", profileName_col[4], "CHILD-SA Rekey", profileName_col[13]);
			else if(profileName_col[4])
				addStatisticsRow("IKE Reauthentication", profileName_col[4], "", "", true);
			else if(profileName_col[13])
				addStatisticsRow("CHILD-SA Rekey", profileName_col[13], "", "", true);
			if(localSelectors || remoteSelectors) {
				var localSubnetLabel = "Local private subnet" + (localSelectors.split(", ").length == 1 ? "" : "s");
				var remoteSubnetLabel = "Remote private subnet" + (remoteSelectors.split(", ").length == 1 ? "" : "s");
				addStatisticsRow(localSubnetLabel, localSelectors, remoteSubnetLabel, remoteSelectors);
			}
			if(bytesIn || bytesOut)
				addStatisticsRow("Traffic In", bytesIn, "Traffic Out", bytesOut);
			if(profileName_col[11])
				addStatisticsRow("IKE Proposal", humanizeIkeProposal(profileName_col[11]), "", "", true);
			detailsTable.appendChild(detailsBody);
			connectionCell.appendChild(detailsTable);
			connectionRow.appendChild(connectionCell);
			connectionBody.appendChild(connectionRow);
			connectionTable.appendChild(connectionBody);

			if(isServerProfile)
				document.getElementById('ipsec_srv_Block').appendChild(connectionTable);
			else
				document.getElementById('ipsec_cli_Block').appendChild(connectionTable);
		}
	}
}

function getIPSecClientStatus(profileStatus){
	var clientRows = profileStatus.split("<");
	var hasClients = false;
	for(var i = 0; i < clientRows.length; i++){
		if(clientRows[i] == "")
			continue;
		var clientFields = clientRows[i].split(">");
		if(clientFields[15] == "server" || (clientFields[15] != "client" &&
			(clientFields[14] == "Host-to-Net" || clientFields[14] == "Host-to-Netv2")))
			continue;
		hasClients = true;
		if(clientFields[1] == "1")
			return "connected";
	}
	return hasClients ? "connecting" : "none";
}

function show_vpnc_rulelist(){
	if(vpnc_clientlist_array[0] == "<")
		vpnc_clientlist_array = vpnc_clientlist_array.split("<")[1];

	var vpnc_clientlist_row = vpnc_clientlist_array.split('<');
	var code = "";
	code +='<table style="margin-bottom:30px;" width="70%" border="1" align="left" cellpadding="4" cellspacing="0" class="list_table" id="vpnc_clientlist_table">';
	code +='<tr><th style="height:30px; width:20%;">Status</th>';
	code +='<th style="width:65%;"><div><#IPConnection_autofwDesc_itemname#></div></th>';
	code +='<th style="width:15%;"><div><#QIS_internet_vpn_type#></div></th></tr>';
	if(vpnc_clientlist_array == "")
		code +='<tr><td style="color:#FFCC00;" colspan="6"><#IPConnection_VSList_Norule#></td></tr>';
	else{
		for(var i=0; i<vpnc_clientlist_row.length; i++){
			overlib_str0[i] = "";
			overlib_str1[i] = "";
			code +='<tr id="row'+i+'">';

			var vpnc_clientlist_col = vpnc_clientlist_row[i].split('>');

			if(vpnc_clientlist_col[1] == document.form.vpnc_proto.value.toUpperCase() &&
				vpnc_clientlist_col[2] == document.form.vpnc_heartbeat_x.value &&
				vpnc_clientlist_col[3] == document.form.vpnc_pppoe_username.value)
			{
				if(vpnc_state_t == 0) // initial
					code +='<td><img src="/images/InternetScan.gif"></td>';
				else if(vpnc_state_t == 1) // disconnect
					code +='<td style="color: red;">Error!</td>';
				else // connected
					code +='<td><span>Connected<span></td>';
			}
			else
				code +='<td>Disconnected</td>';

			for(var j=0; j<vpnc_clientlist_col.length; j++){
				if(j == 0){
					if(vpnc_clientlist_col[0].length >32){
						overlib_str0[i] += vpnc_clientlist_col[0];
						vpnc_clientlist_col[0]=vpnc_clientlist_col[0].substring(0, 30)+"...";
						code +='<td style="text-align: left;"title="'+overlib_str0[i]+'">'+ vpnc_clientlist_col[0] +'</td>';
					}else{
						code +='<td style="text-align: left;">'+ vpnc_clientlist_col[0] +'</td>';
					}
				}
				else if(j == 1){
					code += '<td>'+ vpnc_clientlist_col[1] +'</td>';
				}
			}
		}
	}
	code +='</table>';

	document.getElementById("vpnc_clientlist_Block").innerHTML = code;
}

function refresh_ipsec_data() {
	$.ajax({
		url: '/ajax_ipsec.asp',
		dataType: 'script',
		timeout: 1500,
		error: function(xhr){
			// On AJAX error, don't change the status - keep showing last known state
			setTimeout("refresh_ipsec_data()", 2000);
		},
		success: function() {
			ipsec_connect_status_array = [];
			for(var i = 0; i < ipsec_connect_status.length; i += 1) {
				ipsec_connect_status_array[ipsec_connect_status[i][0]] = ipsec_connect_status[i][1];
			}
			document.getElementById('ipsec_srv_Block').innerHTML = "";
			document.getElementById('ipsec_cli_Block').innerHTML = "";
			document.getElementById('ipsec_srv_Empty').style.display = "";
			document.getElementById('ipsec_cli_Empty').style.display = "";
			if(ipsec_connect_status_array["Host-to-Net"] != undefined) {
				var connected_count = (ipsec_connect_status_array["Host-to-Net"].split("<").length);
				if(connected_count > 0) {
					parseIPSecData("Host-to-Net");
				}
			}
			if(ipsec_connect_status_array["Host-to-Netv2"] != undefined) {
				var connected_count = (ipsec_connect_status_array["Host-to-Netv2"].split("<").length);
				if(connected_count > 0) {
					parseIPSecData("Host-to-Netv2");
				}
			}
			if(ipsec_connect_status_array["other"] != undefined) {
				parseIPSecData("other");
				var ipsec_client_status = getIPSecClientStatus(ipsec_connect_status_array["other"]);
				if(ipsec_client_status != "none") {
					if(document.getElementById("ipsec_cli_Block_Running")) {
						document.getElementById("ipsec_cli_Block_Running").innerHTML = "";
					}
				}
				else {
					// No active connections - check if enabled but not connected
					if('<% nvram_get("ipsec_client_enable"); %>' == "1") {
						document.getElementById("ipsec_cli_Block_Running").innerHTML = " - Connecting...";
					}
					else {
						document.getElementById("ipsec_cli_Block_Running").innerHTML = ' - <span style="background-color: transparent; color: white;">Stopped</span>';
					}
				}
			}
			else {
				// No status data available
				if('<% nvram_get("ipsec_client_enable"); %>' == "1") {
					document.getElementById("ipsec_cli_Block_Running").innerHTML = " - Connecting...";
				}
				else {
					document.getElementById("ipsec_cli_Block_Running").innerHTML = ' - <span style="background-color: transparent; color: white;">Stopped</span>';
				}
			}
			setTimeout("refresh_ipsec_data()", 2000);
		}
	});
}


function parseOpenConnectStatus(unit, ipaddress, ripaddress){
	var blockId = "openconnect" + unit + "_Block";
	document.getElementById(blockId).innerHTML = "";
	var code = "";
	
	if (!ipaddress && !ripaddress) {
		return;  /* No connection info */
	}
	
	code += '<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable_table ipsecStatistics"><colgroup><col style="width:20%"><col style="width:30%"><col style="width:20%"><col style="width:30%"></colgroup><thead><tr><td colspan="4">Statistics</td></tr></thead>';
	
	if (ipaddress != "") {
		code += '<tr><th class="statcell">Public IP</th>';
		code += '<td class="statcell">' + ripaddress +'</td>';
		code += '<th class="statcell">Local IP</th>';
		code += '<td class="statcell">' + ipaddress +'</td></tr>';
	}
	
	code += '</table>';
	document.getElementById(blockId).innerHTML += code;
}


</script>
</head>

<body onload="initial();" class="bg">
<div id="TopBanner"></div>

<div id="Loading" class="popup_bg"></div>

<iframe name="hidden_frame" id="hidden_frame" src="" width="0" height="0" frameborder="0"></iframe>

<form method="post" name="form" id="ruleForm" action="/start_apply.htm" target="hidden_frame">
<input type="hidden" name="current_page" value="Advanced_VPNStatus.asp">
<input type="hidden" name="next_page" value="Advanced_VPNStatus.asp">
<input type="hidden" name="modified" value="0">
<input type="hidden" name="action_mode" value="">
<input type="hidden" name="action_script" value="">
<input type="hidden" name="action_wait" value="0">
<input type="hidden" name="first_time" value="">
<input type="hidden" name="SystemCmd" value="">
<input type="hidden" name="preferred_lang" id="preferred_lang" value="<% nvram_get("preferred_lang"); %>">
<input type="hidden" name="firmver" value="<% nvram_get("firmver"); %>">
<input type="hidden" name="vpnc_proto" value="<% nvram_get("vpnc_proto"); %>">
<input type="hidden" name="vpnc_pppoe_username" value="<% nvram_get("vpnc_pppoe_username"); %>">
<input type="hidden" name="vpnc_heartbeat_x" value="<% nvram_get("vpnc_heartbeat_x"); %>">

<table class="content" align="center" cellpadding="0" cellspacing="0">
  <tr>
    <td width="17">&nbsp;</td>
    <td valign="top" width="202">
      <div id="mainMenu"></div>
      <div id="subMenu"></div></td>
    <td valign="top">
        <div id="tabMenu" class="submenuBlock"></div>

      <!--===================================Beginning of Main Content===========================================-->
      <table width="98%" border="0" align="left" cellpadding="0" cellspacing="0">
        <tr>
          <td valign="top">
            <table width="760px" border="0" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTitle" id="FormTitle">
                <tbody>
                <tr bgcolor="#4D595D">
                <td valign="top">
                <div>&nbsp;</div>
                <div class="formfonttitle">VPN - Status</div>
		<div style="margin:10px 0 10px 5px;" class="splitLine"></div>
				<table width="100%" id="server1" style="margin-bottom:20px;" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td>OpenVPN Server 1<span id="server1_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;">
							<div id="server1_Block"></div>
						</td>
					</tr>

				</table>
				<table width="100%" id="server2" style="margin-bottom:20px;" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td>OpenVPN Server 2<span id="server2_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;">
							<div id="server2_Block"></div>
						</td>
					</tr>

				</table>
				<div id="ipsecsrv" style="margin-bottom:20px;">
				<table width="100%" id="ipsec_srv_Empty" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
					<thead>
						<tr>
							<td>IPSec Server<span id="ipsec_srv_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;"></td>
					</tr>
				</table>
				<div id="ipsec_srv_Block"></div>
				</div>
				<table width="100%" id="client1" style="margin-bottom:20px;" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td>OpenVPN <span id="client1_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;">
							<div id="client1_Block"></div>
						</td>
					</tr>

				</table>
				<table width="100%" id="client2" style="margin-bottom:20px;" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td>OpenVPN <span id="client2_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;">
							<div id="client2_Block"></div>
						</td>
					</tr>

				</table>
				<table width="100%" id="client3" style="margin-bottom:20px;" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td>OpenVPN <span id="client3_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;">
							<div id="client3_Block"></div>
						</td>
					</tr>

				</table>
				<table width="100%" id="client4" style="margin-bottom:20px;" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td>OpenVPN <span id="client4_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;">
							<div id="client4_Block"></div>
						</td>
					</tr>

				</table>
				<table width="100%" id="client5" style="margin-bottom:20px;" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
					<thead>
						<tr>
							<td>OpenVPN <span id="client5_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;">
							<div id="client5_Block"></div>
						</td>
					</tr>

				</table>
				<div id="ipsecclnt" style="margin-bottom:20px;">
				<table width="100%" id="ipsec_cli_Empty" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
					<thead>
						<tr>
							<td>IPSec Clients<span id="ipsec_cli_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;"></td>
					</tr>
				</table>
				<div id="ipsec_cli_Block"></div>
				</div>
				<table width="100%" id="openconnect1" style="margin-bottom:20px;" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
														<td>OpenConnect Client 1<span id="openconnect1_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;">
							<div id="openconnect1_Block"></div>
						</td>
					</tr>
				</table>
				<table width="100%" id="openconnect2" style="margin-bottom:20px;" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
														<td>OpenConnect Client 2<span id="openconnect2_Block_Running" style="background: transparent;"></span></td>
						</tr>
					</thead>
					<tr>
						<td style="border: none;">
							<div id="openconnect2_Block"></div>
						</td>
					</tr>
				</table>

				<div class="apply_gen">
					<input name="button" type="button" class="button_gen" onclick="applyRule();" value="<#CTL_refresh#>"/>
				</div>
			  </td></tr>
	        </tbody>
            </table>
            </form>
            </td>

       </tr>
      </table>
      <!--===================================Ending of Main Content===========================================-->
    </td>
    <td width="10" align="center" valign="top">&nbsp;</td>
  </tr>
</table>
<div id="footer"></div>
</body>
</html>


