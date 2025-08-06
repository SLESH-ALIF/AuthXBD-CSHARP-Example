using System;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace AuthXBD
{
    class Program
    {

        /*
        * 
        * WATCH THIS VIDEO TO SETUP APPLICATION: https://youtube.com/watch?v=RfDTdiBq4_o
        * 
        * READ HERE TO LEARN ABOUT KEYAUTH FUNCTIONS https://github.com/KeyAuth/KeyAuth-CSHARP-Example#keyauthapp-instance-definition
        *
        */

        public static api AuthXBDApp = new api(
            name: "ganjaman", // Application Name
            ownerid: "CTuRZnMrAP", // Account ID
            version: "1.0", // Application version
            url: "https://authxbd.top/api/" // AuthXBD API URL
        );

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern ushort GlobalFindAtom(string lpString);

        static void Main(string[] args)
        {

            securityChecks();

            Console.Title = "AuthXBD Loader";
            Console.WriteLine("\n\n Connecting to AuthXBD...");
            AuthXBDApp.init();

            if (!AuthXBDApp.response.success)
            {
                Console.WriteLine("\n Status: " + AuthXBDApp.response.message);
                Thread.Sleep(1500);
                TerminateProcess(GetCurrentProcess(), 1);
            }

            Console.Write("\n [1] Login\n [2] Register\n [3] License key only\n [4] Forgot password\n\n Choose option: ");

            string username, password, key, email, code;

            int option = int.Parse(Console.ReadLine());
            switch (option)
            {
                case 1:
                    Console.Write("\n\n Enter username: ");
                    username = Console.ReadLine();
                    Console.Write("\n\n Enter password: ");
                    password = Console.ReadLine();
                    Console.Write("\n\n Enter 2fa code: (not using 2fa? Just press enter) ");
                    code = Console.ReadLine();
                    AuthXBDApp.login(username, password, code);
                    break;
                case 2:
                    Console.Write("\n\n Enter username: ");
                    username = Console.ReadLine();
                    Console.Write("\n\n Enter password: ");
                    password = Console.ReadLine();
                    Console.Write("\n\n Enter license: ");
                    key = Console.ReadLine();
                    Console.Write("\n\n Enter email (just press enter if none): ");
                    email = Console.ReadLine();
                    AuthXBDApp.register(username, password, key, email);
                    break;
                case 3:
                    Console.Write("\n\n Enter license: ");
                    key = Console.ReadLine();
                    Console.Write("\n\n Enter 2fa code: (not using 2fa? Just press enter) ");
                    code = Console.ReadLine();
                    AuthXBDApp.license(key, code);
                    break;
                case 4:
                    Console.Write("\n\n Enter username: ");
                    username = Console.ReadLine();
                    Console.Write("\n\n Enter email: ");
                    email = Console.ReadLine();
                    AuthXBDApp.forgot(username, email);
                    // don't proceed to app, user hasn't authenticated yet.
                    Console.WriteLine("\n Status: " + AuthXBDApp.response.message);
                    Thread.Sleep(2500);
                    TerminateProcess(GetCurrentProcess(), 1);
                    break;
                default:
                    Console.WriteLine("\n\n Invalid Selection");
                    Thread.Sleep(2500);
                    TerminateProcess(GetCurrentProcess(), 1);
                    break; // no point in this other than to not get error from IDE
            }

            if (!AuthXBDApp.response.success)
            {
                Console.WriteLine("\n Status: " + AuthXBDApp.response.message);
                Thread.Sleep(2500);
                TerminateProcess(GetCurrentProcess(), 1);
            }

            Console.WriteLine("\n Logged In!"); // at this point, the client has been authenticated. Put the code you want to run after here

            if(string.IsNullOrEmpty(AuthXBDApp.response.message)) TerminateProcess(GetCurrentProcess(), 1);

            // user data
            Console.WriteLine("\n AuthXBD User data:");
            Console.WriteLine(" Username: " + AuthXBDApp.user_data.username);
            if (AuthXBDApp.user_data.subscriptions != null && AuthXBDApp.user_data.subscriptions.Count > 0)
                Console.WriteLine(" License: " + AuthXBDApp.user_data.subscriptions[0].key);
            Console.WriteLine(" IP address: " + AuthXBDApp.user_data.ip);
            Console.WriteLine(" Hardware-Id: " + AuthXBDApp.user_data.hwid);
            Console.WriteLine(" Created at: " + UnixTimeToDateTime(long.Parse(AuthXBDApp.user_data.createdate)));
            if (!string.IsNullOrEmpty(AuthXBDApp.user_data.lastlogin)) // don't show last login on register since there is no last login at that point
                Console.WriteLine(" Last login at: " + UnixTimeToDateTime(long.Parse(AuthXBDApp.user_data.lastlogin)));
            if (AuthXBDApp.user_data.subscriptions != null && AuthXBDApp.user_data.subscriptions.Count > 0)
            {
                Console.WriteLine(" Your subscription(s):");
                for (var i = 0; i < AuthXBDApp.user_data.subscriptions.Count; i++)
                {
                    Console.WriteLine(" Subscription name: " + AuthXBDApp.user_data.subscriptions[i].subscription + " - Expires at: " + UnixTimeToDateTime(long.Parse(AuthXBDApp.user_data.subscriptions[i].expiry)) + " - Time left in seconds: " + AuthXBDApp.user_data.subscriptions[i].timeleft);
                }
            }

            Console.Write("\n [1] Enable 2FA\n [2] Disable 2FA\n Choose option: ");
            int tfaOptions = int.Parse(Console.ReadLine());
            switch (tfaOptions)
            {
                case 1:
                    AuthXBDApp.enable2fa();
                    break;
                case 2:
                    Console.Write("Enter your 6 digit authorization code: ");
                    code = Console.ReadLine();
                    AuthXBDApp.disable2fa(code);
                    break;
                default:
                    Console.WriteLine("\n\n Invalid Selection");
                    Thread.Sleep(2500);
                    TerminateProcess(GetCurrentProcess(), 1);
                    break; // no point in this other than to not get error from IDE
            }

            Console.WriteLine("\n Closing in five seconds...");
            Thread.Sleep(-1);
            Environment.Exit(0);
        }

        public static bool SubExist(string name)
        {
            if(AuthXBDApp.user_data.subscriptions != null && AuthXBDApp.user_data.subscriptions.Exists(x => x.subscription == name))
                return true;
            return false;
        }
		
        public static DateTime UnixTimeToDateTime(long unixtime)
        {
            DateTime dtDateTime = new DateTime(1970, 1, 1, 0, 0, 0, 0, System.DateTimeKind.Local);
            try
            {
                dtDateTime = dtDateTime.AddSeconds(unixtime).ToLocalTime();
            }
            catch
            {
                dtDateTime = DateTime.MaxValue;
            }
            return dtDateTime;
        }

        static void checkAtom()
        {
            Thread atomCheckThread = new Thread(() =>
            {
                while (true)
                {
                    Thread.Sleep(60000); // give people 1 minute to login

                    ushort foundAtom = GlobalFindAtom(AuthXBDApp.ownerid);
                    if (foundAtom == 0)
                    {
                        TerminateProcess(GetCurrentProcess(), 1);
                    }
                }
            });

            atomCheckThread.IsBackground = true; // Ensure the thread does not block program exit
            atomCheckThread.Start();
        }

        static void securityChecks()
        {
            // check if the Loader was executed by a different program
            var frames = new StackTrace().GetFrames();
            foreach (var frame in frames)
            {
                MethodBase method = frame.GetMethod();
                if (method != null && method.DeclaringType?.Assembly != Assembly.GetExecutingAssembly())
                {
                    TerminateProcess(GetCurrentProcess(), 1);
                }
            }

            // check if HarmonyLib is attempting to poison our program
            var harmonyAssembly = AppDomain.CurrentDomain
            .GetAssemblies()
            .FirstOrDefault(a => a.GetName().Name == "0Harmony");

            if (harmonyAssembly != null)
            {
                TerminateProcess(GetCurrentProcess(), 1);
            }

            checkAtom();
        }



        static string random_string()
        {
            string str = null;

            Random random = new Random();
            for (int i = 0; i < 5; i++)
            {
                str += Convert.ToChar(Convert.ToInt32(Math.Floor(26 * random.NextDouble() + 65))).ToString();
            }
            return str;
        }
    }
}
