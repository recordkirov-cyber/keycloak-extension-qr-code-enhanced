<#import "template.ftl" as layout>
<@layout.registrationLayout displayInfo=true; section>
    <#if section = "title">
        ${msg("doTotpThenQrScan")}
    <#elseif section = "header">
        ${msg("doTotpThenQrScan")}
    <#elseif section = "form">

        <div class="alert alert-info">
            <span class="kc-feedback-text">${msg("totpThenQrScanInfo")}</span>
        </div>

        <#if totpError??>
            <div class="alert alert-error">
                <span class="kc-feedback-text">${totpError}</span>
            </div>
        </#if>

        <div class="alert alert-warning">
            <span class="kc-feedback-text">${msg("doQrCodeWarning")}</span>
        </div>

        <div id="com-codgin-qr-auth-js-target"
        style='padding-top: 15px; padding-bottom: 15px; width: 45%; <#if alignment == "Center">margin-left: auto; margin-right: auto;<#elseif alignment == "Right">margin-left: auto; </#if>'
        onClick="this.style.pointerEvents='none'; this.style.opacity='0.5'; onClick="document.forms['com-codgin-qrcode-${QRauthExecId}'].submit();">
            <span style="display: none;">${QRauthToken}</span>
            <img id="com-codgin-qr-auth-qr-code" src="data:image/png;base64,${QRauthImage}" alt="Figure: Barcode">
        </div>

        <#if sendEmailFallback && userEmail?? && userEmail != "">
            <div class="alert alert-info">
                <span class="kc-feedback-text">${msg("emailFallbackSent", userEmail)}</span>
            </div>
        </#if>

        <p style="padding-top: 15px; padding-bottom: 15px;"><b>${msg("username")}:</b> ${username}</p>
        <p style="padding-top: 5px; padding-bottom: 5px;"><b>${msg("session")}:</b> ${tabId}</p>

        <form id="com-codgin-qrcode-${QRauthExecId}" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
            <input type="hidden" name="authenticationExecution" value="${QRauthExecId}">
            <input type="submit" value="${msg("doLogIn")}" class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonLargeClass!}"/>
        </form>

        <#if refreshRate != 0>
            <script>
                // Auto-refresh the page after the configured refresh rate
                setTimeout(function() {
                    document.getElementById("com-codgin-qrcode-${QRauthExecId}").submit();
                }, ${refreshRate}000);
            </script>
        </#if>

        <script type="text/javascript">
            var getUrlParameter = function getUrlParameter(sParam) {
                var sPageURL = window.location.search.substring(1),
                    sURLVariables = sPageURL.split('&'),
                    sParameterName,
                    i;
                for (i = 0; i < sURLVariables.length; i++) {
                    sParameterName = sURLVariables[i].split('=');
                    if (sParameterName[0] === sParam) {
                        return true;
                    }
                }
                return false;
            };
            if (getUrlParameter('qr_code_originated') == true) {
                document.getElementById("com-codgin-qr-auth").style.display = "none";
            }
        </script>
    </#if>
</@layout.registrationLayout>