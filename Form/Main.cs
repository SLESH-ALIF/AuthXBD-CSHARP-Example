using Loader;
using System;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace AuthXBD
{
    public partial class Main : Form
    {
        /*
        * 
        * WATCH THIS VIDEO TO SETUP APPLICATION: https://www.youtube.com/watch?v=RfDTdiBq4_o
        * 
	     * READ HERE TO LEARN ABOUT KEYAUTH FUNCTIONS https://github.com/KeyAuth/KeyAuth-CSHARP-Example#keyauthapp-instance-definition
		 *
        */

        string chatchannel = "test"; // chat channel name, must be set in order to send/retrieve messages


        public Main()
        {
            InitializeComponent();
            Drag.MakeDraggable(this);
        }

        private async void Main_Load(object sender, EventArgs e)
        {
            userDataField.Items.Add($"Username: {Login.AuthXBDApp.user_data.username}");
            if (Login.AuthXBDApp.user_data.subscriptions != null && Login.AuthXBDApp.user_data.subscriptions.Count > 0)
            {
                userDataField.Items.Add($"License: {Login.AuthXBDApp.user_data.subscriptions[0].key}");
                userDataField.Items.Add($"Expires: {Login.AuthXBDApp.user_data.subscriptions[0].expiration}");
                userDataField.Items.Add($"Subscription: {Login.AuthXBDApp.user_data.subscriptions[0].subscription}");
            }
            userDataField.Items.Add($"IP: {Login.AuthXBDApp.user_data.ip}");
            userDataField.Items.Add($"HWID: {Login.AuthXBDApp.user_data.hwid}");
            userDataField.Items.Add($"Creation Date: {Login.AuthXBDApp.user_data.CreationDate}");
            userDataField.Items.Add($"Last Login: {Login.AuthXBDApp.user_data.LastLoginDate}");
        }

        public static bool SubExist(string name, int len)
        {
            if (Login.AuthXBDApp.user_data.subscriptions != null)
            {
                for (var i = 0; i < len && i < Login.AuthXBDApp.user_data.subscriptions.Count; i++)
                {
                    if (Login.AuthXBDApp.user_data.subscriptions[i].subscription == name)
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private async void timer1_Tick(object sender, EventArgs e)
        {
            chatroomGrid.Rows.Clear();
            timer1.Interval = 15000; // get chat messages every 15 seconds
            if (!String.IsNullOrEmpty(chatchannel))
            {
                var messages = await Login.AuthXBDApp.chatget(chatchannel);
                if (messages == null)
                {
                    chatroomGrid.Rows.Insert(0, "AuthXBD", "No Chat Messages", api.UnixTimeToDateTime(DateTimeOffset.Now.ToUnixTimeSeconds()));
                }
                else
                {
                    foreach (var message in messages)
                    {
                        chatroomGrid.Rows.Insert(0, message.author, message.message, api.UnixTimeToDateTime(long.Parse(message.timestamp)));
                    }
                }
            }
            else
            {
                timer1.Stop();
                chatroomGrid.Rows.Insert(0, "AuthXBD", "No Chat Messages", api.UnixTimeToDateTime(DateTimeOffset.Now.ToUnixTimeSeconds()));
            }
        }

        private async void sendWebhookBtn_Click_1(object sender, EventArgs e)
        {
            await Login.AuthXBDApp.webhook(webhookID.Text, webhookBaseURL.Text);
            MessageBox.Show(Login.AuthXBDApp.response.message);
        }

        private async void setUserVarBtn_Click_1(object sender, EventArgs e)
        {
            await Login.AuthXBDApp.setvar(varField.Text, varDataField.Text);
            MessageBox.Show(Login.AuthXBDApp.response.message);
        }

        private async void fetchUserVarBtn_Click_1(object sender, EventArgs e)
        {
            await Login.AuthXBDApp.getvar(varField.Text);
            MessageBox.Show(Login.AuthXBDApp.response.message);
        }

        private async void sendLogDataBtn_Click(object sender, EventArgs e)
        {
            await Login.AuthXBDApp.log(logDataField.Text);
            MessageBox.Show(Login.AuthXBDApp.response.message);
        }

        private async void checkSessionBtn_Click_1(object sender, EventArgs e)
        {
            await Login.AuthXBDApp.check();
            MessageBox.Show(Login.AuthXBDApp.response.message);
        }

        private async void fetchGlobalVariableBtn_Click_1(object sender, EventArgs e)
        {
            string globalVal = await Login.AuthXBDApp.var(globalVariableField.Text);
            MessageBox.Show(globalVal);
            MessageBox.Show(Login.AuthXBDApp.response.message);
        }

        private async void sendMsgBtn_Click_1(object sender, EventArgs e)
        {
            if (await Login.AuthXBDApp.chatsend(chatMsgField.Text, chatchannel))
            {
                chatroomGrid.Rows.Insert(0, Login.AuthXBDApp.user_data.username, chatMsgField.Text, api.UnixTimeToDateTime(DateTimeOffset.Now.ToUnixTimeSeconds()));
            }
            else
            {
                MessageBox.Show(Login.AuthXBDApp.response.message);
            }
        }

        private async void closeBtn_Click(object sender, EventArgs e)
        {
            await Login.AuthXBDApp.logout();
            Environment.Exit(0);
        }

        private void minBtn_Click(object sender, EventArgs e)
        {
            this.WindowState = FormWindowState.Maximized;
        }

        private async void downloadFileBtn_Click(object sender, EventArgs e)
        {
            byte[] result = await Login.AuthXBDApp.download("");
            if (!Login.AuthXBDApp.response.success)
            {
                Console.WriteLine("\n Status: " + Login.AuthXBDApp.response.message);
                Thread.Sleep(2500);
                Environment.Exit(0);
            }
            else
                File.WriteAllBytes($@"{filePathField.Text}" + $"\\{fileExtensionField.Text}", result);
        }

        private async void enableTfaBtn_Click(object sender, EventArgs e)
        {
            string code = string.IsNullOrEmpty(tfaField.Text) ? null : tfaField.Text;

            await Login.AuthXBDApp.enable2fa(code);

            MessageBox.Show(Login.AuthXBDApp.response.message);
        }

        private async void disableTfaBtn_Click(object sender, EventArgs e)
        {
            await Login.AuthXBDApp.disable2fa(tfaField.Text);
            MessageBox.Show(Login.AuthXBDApp.response.message);
        }

        private async void banBtn_Click(object sender, EventArgs e)
        {
            await Login.AuthXBDApp.ban("Testing ban function");
            MessageBox.Show(Login.AuthXBDApp.response.message);
        }
    }
}