using System;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

class Program
{
    static void Main()
    {
        Console.WriteLine("input password text:");
        string cipher = Console.ReadLine().Trim();
        byte[] blob = Convert.FromBase64String(cipher);

        // Xshell 7/8 密钥：SHA256( reverse(SID) + 用户名 )，取当前 Windows 用户
        string user = Environment.UserName;
        string sid = WindowsIdentity.GetCurrent().User.Value;
        byte[] key = SHA256.HashData(Encoding.ASCII.GetBytes(new string(sid.Reverse().ToArray()) + user));

        // RC4 解密（前 N-32 字节为密文，末 32 字节为 SHA256 校验）
        byte[] s = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        int j = 0;
        for (int i = 0; i < 256; i++)
        {
            j = (j + s[i] + key[i % key.Length]) & 255;
            (s[i], s[j]) = (s[j], s[i]);
        }

        byte[] plain = new byte[blob.Length - 32];
        int x = 0, y = 0;
        for (int k = 0; k < plain.Length; k++)
        {
            x = (x + 1) & 255;
            y = (y + s[x]) & 255;
            (s[x], s[y]) = (s[y], s[x]);
            plain[k] = (byte)(blob[k] ^ s[(s[x] + s[y]) & 255]);
        }

        Console.WriteLine(Encoding.UTF8.GetString(plain));
    }
}
