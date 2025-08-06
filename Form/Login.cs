using Loader;
using System;
using System.Diagnostics;
using System.Net;
using System.Windows.Forms;

namespace AuthXBD
{
    public partial class Login : Form
    {

        /*
        * 
        * WATCH THIS VIDEO TO SETUP APPLICATION: https://youtube.com/watch?v=RfDTdiBq4_o
        * 
		 * READ HERE TO LEARN ABOUT KEYAUTH FUNCTIONS https://github.com/KeyAuth/KeyAuth-CSHARP-Example#keyauthapp-instance-definition
		 *
        */

        public static api AuthXBDApp = new api(
             name: "ganjaman", // App name
             ownerid: "CTuRZnMrAP", // Account ID
             version: "1.0", // Application version
             url: "https://authxbd.top/api/" // AuthXBD API URL
         );

        public Login()
        {
            InitializeComponent();
            Drag.MakeDraggable(this);
        }

        #region Misc References
        public static bool SubExist(string name)
        {
            if(AuthXBDApp.user_data.subscriptions != null && AuthXBDApp.user_data.subscriptions.Exists(x => x.subscription == name))
                return true;
            return false;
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
        #endregion

        private async void Login_Load(object sender, EventArgs e)
        {
            await AuthXBDApp.init();
            
            if (!AuthXBDApp.response.success)
            {
                MessageBox.Show(AuthXBDApp.response.message);
                Environment.Exit(0);
            }
        }
        
        private async void linkLabel1_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            await AuthXBDApp.forgot(usernameField.Text, emailField.Text);
            MessageBox.Show("Status: " + AuthXBDApp.response.message);
        }

        private async void loginBtn_Click_1(object sender, EventArgs e)
        {
            await AuthXBDApp.login(usernameField.Text, passwordField.Text);
            if (AuthXBDApp.response.success)
            {
                Main main = new Main();
                main.Show();
                this.Hide();
            }
            else
                MessageBox.Show("Status: " + AuthXBDApp.response.message);
        }

        private async void registerBtn_Click(object sender, EventArgs e)
        {
            string email = this.emailField.Text;
            if (email == "Email (leave blank if none)")
            { // default value
                email = null;
            }

            await AuthXBDApp.register(usernameField.Text, passwordField.Text, keyField.Text, email);
            if (AuthXBDApp.response.success)
            {
                Main main = new Main();
                main.Show();
                this.Hide();
            }
            else
                MessageBox.Show("Status: " + AuthXBDApp.response.message);
        }

        private async void licenseBtn_Click(object sender, EventArgs e)
        {
            await AuthXBDApp.license(keyField.Text, tfaField.Text);
            if (AuthXBDApp.response.success)
            {
                Main main = new Main();
                main.Show();
                this.Hide();
            }
            else
               MessageBox.Show("Status: " + AuthXBDApp.response.message);
        }

        private void closeBtn_Click(object sender, EventArgs e)
        {
            Environment.Exit(0);
        }

        private void minBtn_Click(object sender, EventArgs e)
        {
            this.WindowState = FormWindowState.Minimized;
        }
    }
}
