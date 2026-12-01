<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<script language="JavaScript" type="text/javascript" src="/js/jquery.js"></script>
<style type="text/css">
body { margin: 0; }
#noteArea0 {
	box-sizing: border-box;
	width: 100%;
	padding: 12px;
	font: 13px/1.5 Arial, sans-serif;
	color: #fff;
	background: rgb(43, 55, 59);
	border: 1px solid #68777a;
	resize: none;
}
</style>
<script>
function reSize(){
	parent.document.getElementById('status_iframe').height=document.body.scrollHeight;	
}
var content = "";
function GenContent(){
	var dead = 0;
	$.ajax({
		url: '/release_note0.asp',
		dataType: 'text',
		timeout: 1500,
		error: function(xhr){
			if(dead > 30){
				$("#noteArea0").html("<#FW_rlnote_failed#>");
			}
			else{
				dead++;
				setTimeout("GenContent();", 1000);
			}
		},

		success: function(resp){
			content = resp.replace(/\r?\n[ \t]{8,}(?=\S)/g, " ");
			if(content.length > 10){
				$("#noteArea0").val(content);
			}
			else{
				$("#noteArea0").html("<#FW_rlnote_failed#>");
			}
		}
	});
}
</script>		
</head>		
<body onload="GenContent();reSize();">
<textarea cols='63' rows='18' wrap='soft' id="noteArea0" readonly='readonly'>
</textarea>
</body>
</html>
