// An AI agent guarded by InnerWarden: one Ubuntu 24.04 VM in the deployer's
// own Azure subscription. Build azuredeploy.json (what the "Deploy to Azure"
// button opens) with:  az bicep build --file main.bicep --outfile azuredeploy.json
// and then  python3 deploy/build.py  for the copy per agent, which only
// changes the agent the form starts on.
//
// The VM installs the latest releases at first boot (../setup.sh), so this
// template does not change when the agent or InnerWarden ship.

@description('Azure region for every resource.')
param location string = resourceGroup().location

@description('The AI agent to install. InnerWarden screens what it can for each one; the README says what that is.')
@allowed([
  'openclaw'
  'claude-code'
  'codex'
  'gemini'
  'hermes'
])
param agent string = 'openclaw'

@description('Name of the VM (also used to name its network resources).')
@maxLength(40)
param vmName string = '${agent}-guarded'

@description('VM size. 2 vCPU and 8 GB is comfortable for one agent plus InnerWarden. If Azure says a size is not available in your region or subscription, pick another 2 vCPU size, such as Standard_B2s, Standard_D2s_v5 or Standard_E2as_v7.')
param vmSize string = 'Standard_D2as_v5'

@description('Linux user you will SSH in as. The agent and the InnerWarden CLI are installed for this user.')
param adminUsername string = 'azureuser'

@description('Your SSH public key (the contents of ~/.ssh/id_ed25519.pub or id_rsa.pub). Password login is disabled.')
param sshPublicKey string

@description('Who may reach SSH (port 22): an IP or CIDR such as 203.0.113.7/32, or * for anywhere. Nothing else is opened.')
param sshSourceAddress string = '*'

@description('What InnerWarden does with the agent calls it screens: enforce refuses the high-certainty classes (a hard secret read, destroying the system or a home, taking the guard down, a reverse shell, download-and-run) and lets every other call run with a warning, recorded; monitor records every call and refuses nothing.')
@allowed([
  'enforce'
  'monitor'
])
param guardMode string = 'enforce'

@description('Also install the InnerWarden host stack (sensor, agent, dashboard). Free tier until you add an InnerWarden Pro licence.')
param installHostStack bool = true

@description('Let the InnerWarden installers send one anonymous install ping (version, OS, CPU arch; no IP or host data). See innerwarden.com/privacy.')
param sendInstallPing bool = true

var setupScript = replace(replace(replace(replace(replace(loadTextContent('../setup.sh'),
  '__AGENT__', agent),
  '__ADMIN_USER__', adminUsername),
  '__GUARD_MODE__', guardMode),
  '__HOST_STACK__', installHostStack ? 'true' : 'false'),
  '__SEND_PING__', sendInstallPing ? 'true' : 'false')

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${vmName}-nsg'
  location: location
  properties: {
    securityRules: [
      {
        name: 'ssh'
        properties: {
          priority: 1000
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: sshSourceAddress
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '22'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${vmName}-vnet'
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.42.0.0/16'
      ]
    }
    subnets: [
      {
        name: 'default'
        properties: {
          addressPrefix: '10.42.0.0/24'
          networkSecurityGroup: {
            id: nsg.id
          }
        }
      }
    ]
  }
}

resource publicIp 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: '${vmName}-ip'
  location: location
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: '${vmName}-nic'
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          subnet: {
            id: vnet.properties.subnets[0].id
          }
          publicIPAddress: {
            id: publicIp.id
          }
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: vmName
  location: location
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    osProfile: {
      computerName: vmName
      adminUsername: adminUsername
      customData: base64(setupScript)
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: sshPublicKey
            }
          ]
        }
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        createOption: 'FromImage'
        diskSizeGB: 64
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nic.id
        }
      ]
    }
  }
}

output publicIp string = publicIp.properties.ipAddress
output sshCommand string = 'ssh ${adminUsername}@${publicIp.properties.ipAddress}'
output nextStep string = 'Setup runs for about 5 minutes after the VM starts. Then SSH in and read ~/WELCOME.txt; the log is /var/log/innerwarden-agent-setup.log.'
