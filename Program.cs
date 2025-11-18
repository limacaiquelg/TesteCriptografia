using System.Security.Cryptography;
using System.Text;

namespace TesteCriptografia
{
    public class Program
    {
        private const string key = "0123456789ABCDEF"; // Chave de 16 bytes (128 bits)

        public static void Main()
        {
            string? option;
            do
            {
                Console.WriteLine("-----------------------------------");
                Console.WriteLine("1. CRIPTOGRAFAR");
                Console.WriteLine("2. DESCRIPTOGRAFAR");
                Console.WriteLine("0. SAIR");
                Console.WriteLine("-----------------------------------");
                Console.Write("Escolha uma opção: ");
                option = Console.ReadLine();

                switch (option)
                {
                    case "1":
                        Console.WriteLine("-----------------------------------");
                        Console.Write("Valor a ser criptografado: ");
                        string value = Console.ReadLine() ?? string.Empty;
                        Console.WriteLine("-----------------------------------");
                        string crypted = Criptografar(key, value);
                        Console.WriteLine("Valor Criptografado: " + crypted);
                        Console.WriteLine("-----------------------------------");
                        break;
                    case "2":
                        Console.WriteLine("-----------------------------------");
                        Console.Write("Valor a ser descriptografado: ");
                        string token = Console.ReadLine() ?? string.Empty;
                        Console.WriteLine("-----------------------------------");
                        string decrypted = Descriptografar(key, token);
                        Console.WriteLine("Valor Descriptografado: " + decrypted);
                        Console.WriteLine("-----------------------------------");
                        break;
                    case "0":
                        Console.WriteLine("Saindo...");
                        break;
                    default:
                        Console.WriteLine("Opção inválida. Tente novamente.");
                        break;
                }

                if (option != "0")
                {
                    Console.ReadKey();
                    Console.Clear();
                }

            } while (option != "0");
        }

        private static string Criptografar(string key, string value)
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(12);

            byte[] keyInBytes = Encoding.UTF8.GetBytes(key);
            byte[] valueInBytes = Encoding.UTF8.GetBytes(value);
            byte[] cipherBytes = new byte[valueInBytes.Length];
            byte[] tag = new byte[16];

            using var aes = new AesGcm(keyInBytes, 16);
            aes.Encrypt(nonce, valueInBytes, cipherBytes, tag);

            byte[] combined = new byte[nonce.Length + cipherBytes.Length + tag.Length];
            Buffer.BlockCopy(nonce, 0, combined, 0, nonce.Length);
            Buffer.BlockCopy(cipherBytes, 0, combined, nonce.Length, cipherBytes.Length);
            Buffer.BlockCopy(tag, 0, combined, nonce.Length + cipherBytes.Length, tag.Length);

            return Convert.ToBase64String(combined)
                .TrimEnd('=') // Tratamento URL-safe
                .Replace('+', '-') // Tratamento URL-safe
                .Replace('/', '_');  // Tratamento URL-safe
        }

        private static string Descriptografar(string key, string token)
        {
            byte[] keyInBytes = Encoding.UTF8.GetBytes(key);

            string base64 = token
                .Replace('-', '+') // Tratamento URL-safe
                .Replace('_', '/');  // Tratamento URL-safe

            switch (base64.Length % 4)  // Tratamento URL-safe
            {
                case 2: base64 += "=="; break;
                case 3: base64 += "="; break;
            }

            byte[] data = Convert.FromBase64String(base64);
            byte[] nonce = new byte[12];
            Buffer.BlockCopy(data, 0, nonce, 0, nonce.Length);
            byte[] tag = new byte[16];
            Buffer.BlockCopy(data, data.Length - tag.Length, tag, 0, tag.Length);
            int cipherLength = data.Length - nonce.Length - tag.Length;
            byte[] cipherBytes = new byte[cipherLength];
            Buffer.BlockCopy(data, nonce.Length, cipherBytes, 0, cipherLength);

            byte[] decryptedBytes = new byte[cipherBytes.Length];
            using var aes = new AesGcm(keyInBytes, 16);
            aes.Decrypt(nonce, cipherBytes, tag, decryptedBytes);

            return Encoding.UTF8.GetString(decryptedBytes);
        }
    }
}
