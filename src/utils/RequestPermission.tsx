import { requestNotifications, RESULTS } from 'react-native-permissions'
import MaestraSdk from 'maestra-sdk'

export const requestNotificationPermission = async () => {
  requestNotifications(['alert', 'sound']).then(({ status, settings }) => {
    if (status === RESULTS.GRANTED) {
      console.log('Permission granted')
      MaestraSdk.updateNotificationPermissionStatus(true)
    } else {
      console.log('Permission not granted')
      MaestraSdk.updateNotificationPermissionStatus(false)
    }
  })
}
