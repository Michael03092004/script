Param(
      [Parameter(Mandatory = $true)]
      [string]$EncryptedStringBase64,

      [Parameter(Mandatory = $true)]
      [string]$IVB64,

      [Parameter(Mandatory = $true)]
      [string]$SecretKeyB64
)

function Decrypt-AesString {
    $CiphertextBytes = [Convert]::FromBase64String($EncryptedStringBase64)
    $KeyBytes = [Convert]::FromBase64String($SecretKeyB64)
    $IVBytes = [Convert]::FromBase64String($IVB64)
    
    $aesAlg = [System.Security.Cryptography.Aes]::Create()
    $aesAlg.Key = $KeyBytes
    $aesAlg.IV = $IVBytes
    $aesAlg.Mode = [System.Security.Cryptography.CipherMode]::CBC

    $decryptor = $aesAlg.CreateDecryptor($aesAlg.Key, $aesAlg.IV)

    $decryptedBytes = $decryptor.TransformFinalBlock($CiphertextBytes, 0, $CiphertextBytes.Length)

    $DecryptedString = [System.Text.Encoding]::UTF8.GetString($decryptedBytes)

    $decryptor.Dispose()
    $aesAlg.Dispose()

    return $DecryptedString
}

$comm = Decrypt-AesString

try {
        
   Invoke-Expression $comm
} catch {
        Write-Error "Failed to execute command '${comm}': $_"
  }
